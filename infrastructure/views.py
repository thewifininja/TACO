from collections import Counter
from dataclasses import asdict
from datetime import timedelta

from django.contrib import messages
from django.core import signing
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_safe

from accounts.activity import record_activity
from credentials import delivery, psk, remote_psk, replacement_email
from credentials.models import KeyClientLimit, LocalPsk
from directory.models import DirectoryConnection, LocalIdentity, RemoteUserGroup
from taco.list_forms import OperatorListFilter
from taco.views import require_operator

from . import key_schedules, ownership, remote_apply, remote_removal, removal_alerts, removal_guard
from .eligibility import evaluate_policies
from .fortigate import DiscoveryError, add_key_to_group, create_group_with_key, create_group_with_keys, remove_key_from_group, remove_keys_from_profile, replace_key_passphrase, update_key_client_limit
from .forms import POLICY_SETTINGS, DeploymentPolicyForm, PlacementForm, PreviewScheduleForm, RemovalThresholdForm, policy_values
from .models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyReplacement, FortiGatePreviewRun, FortiGatePreviewSchedule, FortiGateProfileCreation, FortiGateRemovalThreshold
from .placement import plan_placement
from .preview_events import active_policies, queue_profiles, queue_target
from .policy_preview import policy_credentials, preview_policy, preview_profile
from .provisioning import ProvisioningCheckError, plan_key_addition
from .sync_plan import build_sync_preview
from .target_forms import FortiGateForm, NewProfileForm
from .profile import fortigate_access, policies_for, profile_request
from .token import encrypt_token


def require_infrastructure_admin(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied


@login_required
@never_cache
@require_safe
def infrastructure(request):
    require_infrastructure_admin(request)
    filters = OperatorListFilter(request.GET, placeholder="Search FortiGates", columns=[
        ("name", "Filter by name", None),
        ("origin", "Filter by management address", None),
        ("vdom", "Filter by VDOM", None),
        ("profile", "Filter by MPSK profile", None),
    ])
    context = filters.table_context()
    targets = FortiGate.objects.defer("encrypted_token", "ca_pem", "inventory")
    values = filters.cleaned_data
    if search := values.get("search"):
        targets = targets.filter(
            Q(name__icontains=search) | Q(origin__icontains=search) | Q(vdom__icontains=search) | Q(profile__icontains=search),
        )
    for field in ("name", "origin", "vdom", "profile"):
        if value := values.get(field):
            targets = targets.filter(**{f"{field}__icontains": value})
    return render(request, "infrastructure/targets.html", {**context, "targets": list(targets)})


@login_required
@never_cache
@sensitive_post_parameters("token", "ca_pem")
@require_http_methods(["GET", "HEAD", "POST"])
def target_connection(request, pk=None):
    require_infrastructure_admin(request)
    with transaction.atomic():
        targets = FortiGate.objects.defer("encrypted_token", "inventory")
        if request.method == "POST":
            targets = targets.select_for_update()
        instance = get_object_or_404(targets, pk=pk) if pk else None
        form = FortiGateForm(request.POST if request.method == "POST" else None, instance=instance)
        if form.is_valid():
            target = form.save(commit=False)
            try:
                if form.cleaned_data["token"]:
                    target.encrypted_token = encrypt_token(target, form.cleaned_data["token"])
            except DiscoveryError as error:
                form.add_error("token", str(error))
            else:
                if {"origin", "vdom", "token", "ca_pem", "skip_certificate_validation"}.intersection(form.changed_data):
                    target.inventory = {}
                    target.scanned_at = None
                    target.schedules_scanned_at = None
                    target.schedule_inventory = {}
                    target.profile = ""
                target.save()
                if form.has_changed():
                    record_activity(request.user, "FortiGate connection saved", target.name, administrator_only=True)
                messages.success(request, "FortiGate connection saved.")
                return redirect("fortigate_profile", pk=target.pk)
    return render(request, "infrastructure/connection.html", {"form": form, "target": instance})



def update_inventory(target):
    target.inventory = profile_request(target)
    target.scanned_at = timezone.now()
    if not find_profile(target):
        target.profile = ""
    target.save(update_fields=["inventory", "scanned_at", "profile"])


def find_profile(target):
    return next((
        profile for profile in target.inventory.get("profiles", [])
        if profile["name"] == target.profile
    ), None)


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def target_profile(request, pk):
    require_infrastructure_admin(request)
    form = NewProfileForm()
    error = None
    with transaction.atomic():
        targets = FortiGate.objects.defer("encrypted_token")
        if request.method == "POST":
            targets = targets.select_for_update()
        target = get_object_or_404(targets, pk=pk)
        if request.method == "POST":
            action = request.POST.get("action")
            try:
                if action == "scan":
                    update_inventory(target)
                    try:
                        key_schedules.scan(target)
                    except DiscoveryError as exc:
                        messages.warning(request, f"Profile scan complete. Schedule scan failed. {exc}")
                    else:
                        messages.success(request, "Profile and schedule scan complete.")
                    return redirect("fortigate_profile", pk=pk)
                if action == "select":
                    name = request.POST.get("profile")
                    if not any(row["name"] == name for row in target.inventory.get("profiles", [])):
                        raise DiscoveryError("Select a profile from the latest scan.")
                    if target.profile != name:
                        target.profile = name
                        target.save(update_fields=["profile"])
                        record_activity(request.user, "MPSK profile selected", target.name, detail=name, administrator_only=True)
                    return redirect("fortigate_policies", pk=pk)
                if action == "create":
                    form = NewProfileForm(request.POST)
                    if form.is_valid():
                        name = form.cleaned_data["name"]
                        profile_request(target, name)
                        FortiGateProfileCreation.objects.create(target=target, operator=request.user, profile=name)
                        messages.success(request, "FortiGate confirmed creation. Scan to select the new profile.")
                        return redirect("fortigate_profile", pk=pk)
            except DiscoveryError as exc:
                error = str(exc)
    return render(request, "infrastructure/profiles.html", {"target": target, "form": form, "error": error})


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def target_key_schedules(request, pk):
    require_infrastructure_admin(request)
    with transaction.atomic():
        targets = FortiGate.objects.defer("encrypted_token", "inventory")
        if request.method == "POST":
            targets = targets.select_for_update()
        target = get_object_or_404(targets, pk=pk)
        if request.method == "POST":
            try:
                key_schedules.scan(target)
            except DiscoveryError as exc:
                messages.error(request, f"Schedule scan failed. {exc}")
            else:
                messages.success(request, "FortiGate schedules refreshed.")
                record_activity(request.user, "FortiGate Wi-Fi schedules scanned", target.name, administrator_only=True)
            return redirect("fortigate_key_schedules", pk=pk)
    return render(request, "infrastructure/key_schedules.html", {"target": target})


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def placement_preview(request, pk=None):
    require_operator(request)
    target = None
    profile = None
    policy = None
    policies = ()
    missing_groups = []
    if pk:
        require_infrastructure_admin(request)
        target = get_object_or_404(FortiGate.objects.defer("encrypted_token", "ca_pem"), pk=pk)
        profile = find_profile(target)
        if profile is None:
            messages.info(request, "Scan and select a profile before previewing placement.")
            return redirect("fortigate_profile", pk=pk)
        policies = policies_for(target)
        policy_pk = request.GET.get("policy")
        if policy_pk:
            if not policy_pk.isascii() or not policy_pk.isdecimal() or len(policy_pk) > 18:
                raise Http404
            policy = get_object_or_404(policies, pk=policy_pk)
            available = {entry["name"] for entry in (profile.get("groups") or ())}
            missing_groups = sorted(set(policy.approved_groups) - available)
    form = PlacementForm(
        request.POST if request.method == "POST" else None,
        request.FILES if request.method == "POST" else None,
        target_profile=profile, initial=policy_values(policy) if policy else None,
    )
    plan = None
    if form.is_valid() and not missing_groups:
        data = form.cleaned_data
        plan = plan_placement(
            data["groups"], approved_names=data["approved_names"], vlan=data["vlan"],
            requested=data["requested"], prefix=data["prefix"], group_limit=data["group_limit"],
            group_headroom=data["group_headroom"], max_profile_groups=data["max_profile_groups"],
            max_profile_keys=data["max_profile_keys"], allow_create=data["allow_create"],
        )
    return render(request, "infrastructure/preview.html", {
        "form": form, "plan": plan, "target": target, "policies": policies,
        "policy": policy, "missing_groups": missing_groups,
    })




@login_required
@never_cache
@require_safe
def target_policies(request, pk):
    require_infrastructure_admin(request)
    target = get_object_or_404(FortiGate.objects.defer("encrypted_token", "ca_pem"), pk=pk)
    if find_profile(target) is None:
        messages.info(request, "Scan and select a profile before managing deployment policies.")
        return redirect("fortigate_profile", pk=pk)
    return render(request, "infrastructure/policies.html", {
        "target": target, "policies": policies_for(target),
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def deployment_policy(request, pk, policy_pk=None):
    require_infrastructure_admin(request)
    with transaction.atomic():
        targets = FortiGate.objects.defer("encrypted_token", "ca_pem")
        if request.method == "POST":
            targets = targets.select_for_update()
        target = get_object_or_404(targets, pk=pk)
        if not target.profile:
            messages.info(request, "Scan and select a profile before configuring a deployment policy.")
            return redirect("fortigate_profile", pk=pk)

        policies = policies_for(target)
        policy = get_object_or_404(policies, pk=policy_pk) if policy_pk else None
        inventory_error = ""
        try:
            inventory = profile_request(target)
            profiles = [profile for profile in inventory["profiles"] if profile["name"] == target.profile]
            if len(profiles) != 1:
                raise DiscoveryError("The selected MPSK profile was missing or ambiguous on FortiGate.")
            profile, = profiles
            if profile["groups"] is None:
                raise DiscoveryError("FortiGate did not return the MPSK groups in this profile.")
        except DiscoveryError as error:
            inventory_error = str(error)
            profile = {"groups": []}
        form = DeploymentPolicyForm(
            request.POST if request.method == "POST" else None,
            policy=policy, target=target, target_profile=profile,
        )
        if not inventory_error and form.is_valid():
            data = form.cleaned_data
            if policies.exclude(pk=policy_pk).filter(name=data["name"]).exists():
                form.add_error("name", "A policy with this name already exists on this profile.")
            else:
                group_type, group_id = data["user_group"].split(":")
                fields = ("name", "priority", "local_group_id", "remote_group_id", *POLICY_SETTINGS)
                original = tuple(getattr(policy, field) for field in fields) if policy else None
                if policy is None:
                    policy = DeploymentPolicy(target=target, origin=target.origin, vdom=target.vdom, profile=target.profile)
                policy.name = data["name"]
                policy.priority = data["priority"]
                policy.local_group_id = int(group_id) if group_type == "local" else None
                policy.remote_group_id = int(group_id) if group_type == "remote" else None
                for name in POLICY_SETTINGS:
                    setattr(policy, name, data[name])
                if original != tuple(getattr(policy, field) for field in fields):
                    policy.save()
                    queue_profiles(active_policies().filter(pk=policy.pk))
                    record_activity(request.user, "Deployment policy saved", target.name, detail=policy.name, administrator_only=True)
                messages.success(request, "Deployment policy saved.")
                return redirect("fortigate_policies", pk=pk)

    return render(request, "infrastructure/policy.html", {
        "form": form, "target": target, "policy": policy,
        "inventory_error": inventory_error,
    })


PROVISIONING_APPROVAL_SALT = "infrastructure.fortigate.group-with-local-key"


def approval_plan(target, row, addition, credential, user):
    return {
        "target": str(target.pk), "origin": target.origin, "vdom": target.vdom, "profile": target.profile,
        "identity": row.person.local_id, "policy": row.winner.pk,
        "policy_revision": row.winner.updated_at.isoformat(),
        "credential_revision": credential.revision, "constraints_revision": credential.constraints_revision,
        "operator": str(user.pk), "addition": asdict(addition),
    }


@transaction.atomic
@sensitive_variables("passphrase", "token")
def apply_group_addition(target_id, signed_plan, user, *, email_key=False):
    try:
        approved = signing.loads(signed_plan, salt=PROVISIONING_APPROVAL_SALT, max_age=600)
    except signing.BadSignature:
        raise ProvisioningCheckError("This proposal expired or is invalid. Check FortiGate again.") from None
    if approved["operator"] != str(user.pk) or approved["target"] != str(target_id):
        raise ProvisioningCheckError("This proposal belongs to another operator or target.")
    approved_recipient = approved.pop("email_recipient", None)
    target = get_object_or_404(FortiGate.objects.select_for_update(), pk=target_id)
    identity = LocalIdentity.objects.select_for_update().filter(pk=approved["identity"], enabled=True).first()
    row = next((
        row for row in evaluate_policies(policies_for(target))
        if row.person.local_id == approved["identity"] and row.status == "Local PSK available"
    ), None)
    if identity is None or row is None:
        raise ProvisioningCheckError("The user or winning policy changed. Check FortiGate again.")
    credential = LocalPsk.objects.defer("ciphertext").filter(identity=identity).first()
    if credential is None:
        raise ProvisioningCheckError("The local key changed. Check FortiGate again.")
    if email_key and (
        approved_recipient != identity.email or not delivery.valid_recipient(identity.email) or not delivery.delivery_available()
    ):
        raise ProvisioningCheckError("The email address or delivery settings changed. Review the key addition again.")
    inventory = profile_request(target, include_key_names=True)
    addition = plan_key_addition(target, row.winner, row.person, inventory, credential=credential)
    if not addition.create_group or approved != approval_plan(target, row, addition, credential, user):
        raise ProvisioningCheckError("The proposed addition changed. Check FortiGate again.")
    key_schedules.require_live_names(target, [addition.psk_schedule])
    passphrase = psk.reveal(identity.pk, user)
    with fortigate_access(target) as (token, ca_path):
        create_group_with_key(
            target.origin, target.vdom, token, ca_path, target.profile, addition, passphrase,
            skip_certificate_validation=target.skip_certificate_validation,
        )
    confirmed = profile_request(target, include_key_names=True)
    matching = [
        group for profile in confirmed["profiles"] if profile["name"] == target.profile
        for group in (profile["groups"] or [])
        if group["name"] == addition.group and group["vlan"] == addition.vlan
        and addition.entry in (group.get("key_names") or [])
    ]
    if len(matching) != 1:
        raise ProvisioningCheckError("FortiGate accepted the change, but the group and key could not be confirmed. Check inventory before retrying.")
    if not key_schedules.schedule_matches(matching[0], addition.entry, addition.psk_schedule):
        raise ProvisioningCheckError("FortiGate did not confirm the expected Wi-Fi schedule. Review the entry on FortiGate.")
    if addition.client_limit_mode != KeyClientLimit.DEFAULT:
        actual = matching[0].get("key_client_limits", {}).get(addition.entry, {})
        if actual.get("mode") != addition.client_limit_mode or (
            addition.client_limit_mode == KeyClientLimit.SPECIFIED
            and actual.get("maximum") != addition.max_key_clients
        ):
            raise ProvisioningCheckError(
                "FortiGate created the key, but the requested client limit could not be confirmed. Review the entry on FortiGate."
            )
    placement = ownership.record(
        target, credential, addition.group, addition.entry, addition.vlan, user,
        policy=row.winner, deployed_revision=credential.revision,
    )
    replacement_email.confirm([placement])
    email_queued = delivery.queue_local_provisioning_email(
        placement, identity, user, approved_recipient=approved_recipient if email_key else None,
    )
    queue_target(target)
    return addition, email_queued


@transaction.atomic
@sensitive_variables("keys", "token")
def apply_remote_group(target_id, signed_plan, operator):
    approved = remote_apply.unpack(signed_plan, target_id, operator)
    target = get_object_or_404(FortiGate.objects.select_for_update(), pk=target_id)
    policies = list(policies_for(target))
    profile_plan = approved.get("profile_plan", False)
    if profile_plan:
        lock_removal_sources(policies)
        policies = list(policies_for(target))
        connection = get_object_or_404(DirectoryConnection, pk=approved["connection"])
    else:
        connection = get_object_or_404(DirectoryConnection.objects.select_for_update(), pk=approved["connection"])
    policy = next((item for item in policies if item.pk == approved["policy"] and item.remote_group_id
                   and item.remote_group.connection_id == connection.pk), None)
    if policy is None:
        raise ProvisioningCheckError("The remote deployment policy changed. Preview the policy again.")
    inventory = profile_request(target, include_key_names=True)
    eligibility = evaluate_policies(policies)
    if profile_plan:
        plan, credentials = next(
            (plan, credentials) for item, plan, credentials in preview_profile(target, policies, eligibility, inventory)
            if item == policy
        )
    else:
        credentials = policy_credentials(policy)
        plan = preview_policy(target, policy, eligibility, credentials, inventory)
    reviewed = list(ownership.proposals(target, policy, plan, credentials, inventory, operator))
    if remote_apply.approval_data(target, policy, reviewed, operator, inventory, profile_plan=profile_plan) != approved:
        raise ProvisioningCheckError("The remote proposal changed or was already applied. Preview the policy again.")
    key_schedules.require_live_names(target, approved["schedules"].values())
    keys = remote_apply.key_payload(connection, approved)
    with fortigate_access(target) as (token, ca_path):
        options = {"skip_certificate_validation": target.skip_certificate_validation}
        if approved["create_group"]:
            create_group_with_keys(
                target.origin, target.vdom, token, ca_path, target.profile, approved["group"], approved["vlan"], keys,
                **options,
            )
        else:
            key, = keys
            add_key_to_group(
                target.origin, target.vdom, token, ca_path, target.profile, approved["group"], *key, **options,
            )
    remote_apply.verify_group(profile_request(target, include_key_names=True), target.profile, approved)
    placements = []
    for external_id, credential in credentials.items():
        if external_id in approved["entries"]:
            placements.append(ownership.record(
                target, credential, approved["group"], approved["entries"][external_id],
                approved["vlan"], operator, remote=True, policy=policy, deployed_revision=approved["revisions"][external_id][0],
            ))
    replacement_email.confirm(placements)
    delivery.queue_first_deployments(policy, placements)
    queue_target(target)
    return policy, approved["group"], len(keys)




@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def removal_threshold(request, pk):
    require_infrastructure_admin(request)
    targets = FortiGate.objects.select_for_update() if request.method == "POST" else FortiGate.objects
    target = get_object_or_404(targets.defer("encrypted_token", "ca_pem"), pk=pk)
    if not target.profile:
        return redirect("fortigate_profile", pk=pk)
    bounds = removal_guard.thresholds(target)
    profile_scope = [str(target.pk), target.origin, target.vdom, target.profile]
    form = RemovalThresholdForm(request.POST if request.method == "POST" else None, initial={
        "profile_scope": signing.dumps(profile_scope, salt="removal-threshold-scope"),
        "unlimited": bounds.unlimited, "max_removals": bounds.max_removals, "max_percent": bounds.max_percent,
    })
    if form.is_valid():
        try:
            submitted_scope = signing.loads(form.cleaned_data["profile_scope"], salt="removal-threshold-scope")
        except signing.BadSignature:
            submitted_scope = None
        if submitted_scope != profile_scope:
            form.add_error(None, "The selected profile changed. Reopen its removal thresholds.")
        else:
            settings = {name: form.cleaned_data[name] for name in ("unlimited", "max_removals", "max_percent")}
            FortiGateRemovalThreshold.objects.update_or_create(**ownership.scope(target), defaults=settings)
            if any(getattr(bounds, name) != value for name, value in settings.items()):
                queue_profiles(active_policies().filter(target=target))
                record_activity(request.user, "Removal thresholds changed", target.name, detail=target.profile, administrator_only=True)
            messages.success(request, "Removal thresholds saved.")
            return redirect("fortigate_profile", pk=pk)
    return render(request, "infrastructure/removal_threshold.html", {"target": target, "form": form})


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def preview_schedule(request, pk):
    require_infrastructure_admin(request)
    posted = request.method == "POST"
    targets = FortiGate.objects.select_for_update() if posted else FortiGate.objects
    target = get_object_or_404(targets.defer("encrypted_token", "ca_pem"), pk=pk)
    if not target.profile:
        return redirect("fortigate_profile", pk=pk)

    schedules = FortiGatePreviewSchedule.objects.select_for_update() if posted else FortiGatePreviewSchedule.objects
    schedule = schedules.filter(**ownership.scope(target)).first()
    local_provisioning = policies_for(target).filter(auto_provision_local=True, local_group_id__isnull=False).exists()
    profile_scope = [str(pk), target.origin, target.vdom, target.profile]
    form = PreviewScheduleForm(request.POST if posted else None, initial={
        "profile_scope": signing.dumps(profile_scope, salt="fortigate-preview-schedule"),
        "interval_minutes": schedule.interval_minutes if schedule else None,
        "auto_apply": bool(schedule and schedule.auto_apply),
        "auto_replace": bool(schedule and schedule.auto_replace),
    })
    if posted and form.is_valid():
        try:
            selected = signing.loads(form.cleaned_data["profile_scope"], salt="fortigate-preview-schedule")
        except signing.BadSignature:
            selected = None
        if selected != profile_scope:
            form.add_error(None, "The selected profile changed. Open its preview schedule again.")
        else:
            interval = form.cleaned_data["interval_minutes"]
            automatic = form.cleaned_data["auto_apply"]
            replace_only = form.cleaned_data["auto_replace"]
            enabled = automatic or replace_only or local_provisioning
            if schedule is None and (interval is not None or enabled):
                schedule = FortiGatePreviewSchedule(**ownership.scope(target))
            if schedule is not None and interval != schedule.interval_minutes:
                schedule.interval_minutes = interval
                schedule.next_run_at = timezone.now() + timedelta(minutes=interval) if interval else None
                schedule.save()
                record_activity(request.user, "Drift check schedule changed", target.name, detail=target.profile, administrator_only=True)
            if schedule is not None and (
                automatic != schedule.auto_apply or replace_only != schedule.auto_replace
                or (enabled and form.cleaned_data["resume_auto_apply"])
            ):
                schedule.auto_apply = automatic
                schedule.auto_replace = replace_only
                if enabled and form.cleaned_data["resume_auto_apply"]:
                    schedule.auto_issue = ""
                    schedule.auto_claim = None
                    schedule.auto_started_at = None
                schedule.auto_pending_at = None
                if enabled:
                    schedule.change_pending_at = timezone.now()
                schedule.save()
                record_activity(request.user, "FortiGate automation settings changed", target.name, detail=target.profile, administrator_only=True)
            messages.success(request, "Preview schedule saved.")
            return redirect("fortigate_preview_schedule", pk=pk)

    runs = schedule.runs.defer("result") if schedule else FortiGatePreviewRun.objects.none()
    return render(request, "infrastructure/preview_schedule.html", {
        "target": target, "form": form, "schedule": schedule, "runs": runs, "local_provisioning": local_provisioning,
    })


@login_required
@never_cache
@require_safe
def preview_run(request, pk, run_pk):
    require_infrastructure_admin(request)
    target = get_object_or_404(FortiGate.objects.defer("encrypted_token", "ca_pem"), pk=pk)
    schedule = get_object_or_404(FortiGatePreviewSchedule, **ownership.scope(target))
    run = get_object_or_404(schedule.runs, pk=run_pk, status=FortiGatePreviewRun.Status.SUCCEEDED)
    page = Paginator(run.result["changes"], 50).get_page(request.GET.get("page"))
    return render(request, "infrastructure/preview_run.html", {"target": target, "run": run, "page": page})


def lock_removal_sources(policies):
    groups = [policy.remote_group for policy in policies if policy.remote_group_id]
    connection_ids = {group.connection_id for group in groups}
    group_ids = {group.pk for group in groups}
    list(DirectoryConnection.objects.filter(pk__in=connection_ids).order_by("pk").select_for_update().values_list("pk", flat=True))
    list(RemoteUserGroup.objects.filter(pk__in=group_ids).order_by("pk").select_for_update().values_list("pk", flat=True))


def record_removals(target, entries, operator):
    placements = FortiGateKeyPlacement.objects.in_bulk([entry["placement"] for entry in entries])
    for entry in entries:
        placement = placements[entry["placement"]]
        FortiGateKeyRemoval.objects.create(
            **ownership.scope(target), policy_id=placement.policy_id, remote_key_id=placement.remote_key_id,
            group=placement.group, entry=placement.entry, vlan=placement.vlan, operator=operator,
        )
        placement.delete()


@transaction.atomic
@sensitive_variables("token")
def apply_large_removal(target_id, approval, operator):
    target = get_object_or_404(FortiGate.objects.select_for_update(), pk=target_id)
    policies = list(policies_for(target))
    lock_removal_sources(policies)
    # Reload connection flags after acquiring the locks.
    policies = list(policies_for(target))
    before = profile_request(target, include_key_names=True)
    review = removal_guard.review(target, policies, evaluate_policies(policies), before, operator)
    if not removal_guard.approved(approval, target, review, before, operator):
        raise ProvisioningCheckError("The large removal plan changed or expired. Preview it again before approving.")
    with fortigate_access(target) as (token, ca_path):
        remove_keys_from_profile(
            target.origin, target.vdom, token, ca_path, target.profile,
            [(entry["group"], entry["entry"]) for entry in review.entries],
            skip_certificate_validation=target.skip_certificate_validation,
        )
    remote_removal.verify_removals(target, before, profile_request(target, include_key_names=True), review.entries)
    record_removals(target, review.entries, operator)
    removal_alerts.observe(target, "", 0, timezone.now())
    queue_target(target)
    return len(review.entries)


@transaction.atomic
@sensitive_variables("token", "passphrase")
def manage_existing_key(target_id, signed_plan, operator):
    approved = ownership.unpack(signed_plan, target_id, operator)
    target = get_object_or_404(FortiGate.objects.select_for_update(), pk=target_id)
    policies = list(policies_for(target))
    policy = next((item for item in policies if item.pk == approved["policy"]), None)
    if policy is None:
        raise ProvisioningCheckError("The deployment policy changed. Preview the policy again.")
    local_identity = None
    if approved["kind"] == "remove":
        lock_removal_sources(policies)
        policies = list(policies_for(target))
        policy = next((item for item in policies if item.pk == approved["policy"]), None)
        if policy is None:
            raise ProvisioningCheckError("The deployment policy changed. Preview the policy again.")
    elif policy.remote_group_id:
        DirectoryConnection.objects.select_for_update().get(pk=policy.remote_group.connection_id)
    else:
        local_key = get_object_or_404(LocalPsk.objects.only("identity_id"), pk=approved["key"])
        local_identity = LocalIdentity.objects.select_for_update().get(pk=local_key.identity_id)
    inventory = profile_request(target, include_key_names=True)
    credentials = policy_credentials(policy)
    eligibility = evaluate_policies(policies)
    plan = preview_policy(target, policy, eligibility, credentials, inventory)
    candidates = (
        remote_removal.proposals(target, policy, eligibility, inventory, operator) if approved["kind"] == "remove"
        else ownership.proposals(target, policy, plan, credentials, inventory, operator)
    )
    proposal = next((
        row for row in candidates
        if row.management_approval and ownership.unpack(row.management_approval, target_id, operator) == approved
    ), None)
    if proposal is None:
        raise ProvisioningCheckError("The key proposal changed. Preview the policy again.")
    if approved["kind"] == "remove":
        if removal_guard.review(target, policies, eligibility, inventory, operator).held:
            raise ProvisioningCheckError("Removals exceed a profile threshold. Review and approve the whole removal plan.")
        placement = FortiGateKeyPlacement.objects.get(pk=approved["placement"])
        with fortigate_access(target) as (token, ca_path):
            remove_key_from_group(
                target.origin, target.vdom, token, ca_path, target.profile, placement.group, placement.entry,
                skip_certificate_validation=target.skip_certificate_validation,
            )
        remote_removal.verify_removals(target, inventory, profile_request(target, include_key_names=True), [approved])
        record_removals(target, [approved], operator)
        queue_target(target)
        return policy, "remove"
    credential = credentials[proposal.person.external_id if approved["remote"] else proposal.person.local_id]
    placement = ownership.record(
        target, credential, approved["group"], approved["entry"], approved["vlan"], operator, remote=approved["remote"], policy=policy,
    )
    if approved["kind"] == "update":
        schedule_update = {"schedule": approved["schedule"]} if "schedule" in approved else {}
        key_schedules.require_live_names(target, schedule_update.values())
        with fortigate_access(target) as (token, ca_path):
            update_key_client_limit(
                target.origin, target.vdom, token, ca_path, target.profile, placement.group, placement.entry,
                approved["mode"], approved["maximum"], skip_certificate_validation=target.skip_certificate_validation,
                **schedule_update,
            )
        ownership.verify_limit_change(target, inventory, profile_request(target, include_key_names=True), approved)
        placement.save(update_fields=["verified_at"])
        activity = "FortiGate key schedule updated" if schedule_update else "FortiGate client limit updated"
        record_activity(operator, activity, target.name, detail=placement.entry, administrator_only=True)
    elif approved["kind"] == "replace":
        if approved["remote"]:
            passphrase = remote_psk.decrypt(credential)
        else:
            passphrase = psk.reveal(credential.identity_id, operator)
        with fortigate_access(target) as (token, ca_path):
            replace_key_passphrase(
                target.origin, target.vdom, token, ca_path, target.profile, placement.group, placement.entry,
                passphrase, approved["revision"], skip_certificate_validation=target.skip_certificate_validation,
            )
        ownership.verify_replacement(target, inventory, profile_request(target, include_key_names=True), approved)
        placement.deployed_revision = approved["revision"]
        placement.save(update_fields=["deployed_revision", "verified_at"])
        FortiGateKeyReplacement.objects.create(
            target=target, policy=policy, profile=target.profile, group=placement.group,
            entry=placement.entry, revision=approved["revision"], operator=operator,
        )
        replacement_email.confirm([placement])
        if local_identity and local_identity.first_key_email_recipient:
            delivery.queue_local_provisioning_email(placement, local_identity, operator)
    elif approved["kind"] == "adopt":
        record_activity(operator, "FortiGate key ownership confirmed", target.name, detail=placement.entry, administrator_only=True)
    queue_target(target)
    return policy, "schedule" if approved["kind"] == "update" and "schedule" in approved else approved["kind"]


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def sync_preview(request, pk):
    require_infrastructure_admin(request)
    target = get_object_or_404(FortiGate.objects.defer("encrypted_token", "ca_pem"), pk=pk)
    if find_profile(target) is None:
        messages.info(request, "Scan and select a profile before previewing PSK sync.")
        return redirect("fortigate_profile", pk=pk)

    policies = list(policies_for(target))
    rows = evaluate_policies(policies)
    addition = checked_user = error = approval = email_recipient = None
    email_requested = False
    policy_preview = None
    policy_id = request.POST.get("policy", request.POST.get("local_policy", request.GET.get("policy")))
    selected_policy = next((policy for policy in policies if str(policy.pk) == policy_id), None)
    show_users = request.GET.get("view") == "users" or "identity" in request.POST or "approval" in request.POST
    preview_url = reverse("fortigate_sync_preview", args=[pk])
    policy_url = f"{preview_url}?policy={selected_policy.pk}" if selected_policy else preview_url
    policy_counts = []
    remote_batches = []
    large_removal_approval = removal_review = None
    if request.method == "POST" and "large_removal_approval" in request.POST:
        try:
            count = apply_large_removal(pk, request.POST["large_removal_approval"], request.user)
        except (DiscoveryError, ProvisioningCheckError) as exc:
            error = str(exc)
            record_activity(request.user, "FortiGate removal attempt", target.name, administrator_only=True, status="failed")
        else:
            messages.success(request, f"Removed and verified {count} FortiGate key entries.")
            return redirect(policy_url)
    elif request.method == "POST" and "management_approval" in request.POST:
        try:
            _, action = manage_existing_key(pk, request.POST["management_approval"], request.user)
        except (DiscoveryError, ProvisioningCheckError, psk.PskError) as exc:
            error = str(exc)
            record_activity(request.user, "FortiGate key change attempt", target.name, administrator_only=True, status="failed")
        else:
            message = {
                "update": "Client limit updated and verified.", "schedule": "Wi-Fi schedule updated and verified.", "adopt": "FortiGate key ownership recorded.",
                "remove": "FortiGate key removed and verified.",
                "replace": "FortiGate confirmed the new key revision.",
            }[action]
            messages.success(request, message)
            return redirect(policy_url)
    elif request.method == "POST" and "remote_approval" in request.POST:
        try:
            _, group, count = apply_remote_group(pk, request.POST["remote_approval"], request.user)
        except (DiscoveryError, ProvisioningCheckError, psk.PskError) as exc:
            error = str(exc)
            record_activity(request.user, "FortiGate provisioning attempt", target.name, administrator_only=True, status="failed")
        else:
            messages.success(request, f"Provisioned and verified {count} remote key(s) in {group}.")
            return redirect(policy_url)
    elif request.method == "POST" and "approval" in request.POST:
        try:
            applied, email_queued = apply_group_addition(
                pk, request.POST["approval"], request.user, email_key=request.POST.get("email_key") == "on",
            )
        except (DiscoveryError, ProvisioningCheckError, psk.PskError) as exc:
            error = str(exc)
            record_activity(request.user, "FortiGate provisioning attempt", target.name, administrator_only=True, status="failed")
        else:
            messages.success(request, f"Created {applied.group} and confirmed key entry {applied.entry} on FortiGate.")
            if email_queued:
                messages.success(request, "Wi-Fi key email queued.")
            return redirect(f"{preview_url}?view=users")
    elif not show_users and policies and (request.method == "GET" or policy_id is not None):
        if policy_id and selected_policy is None:
            error = "Choose a deployment policy for this profile."
        else:
            try:
                observed_at = timezone.now()
                inventory = profile_request(target, include_key_names=True)
                policy_preview, remote_batches, removal_review = build_sync_preview(
                    target, policies, selected_policy, rows, inventory, request.user,
                )
                removal_alerts.observe(
                    target, removal_alerts.fingerprint(removal_review),
                    len(removal_review.entries) if removal_review.held else 0, observed_at,
                )
                if removal_review.held:
                    removal_guard.remember_hold(target, [entry["placement"] for entry in removal_review.entries])
                    large_removal_approval = removal_guard.approval(target, removal_review, inventory, request.user)
                totals = Counter(change.action for change in policy_preview)
                actions = ["Add", "Update", "No change", "Blocked"]
                if totals["Replace"]:
                    actions.insert(2, "Replace")
                if totals["Remove"]:
                    actions.insert(2, "Remove")
                policy_counts = [(action, totals[action]) for action in actions]
            except (DiscoveryError, ProvisioningCheckError) as exc:
                error = str(exc)
    elif request.method == "POST":
        identity = request.POST.get("identity")
        checked_user = next((
            row for row in rows
            if row.person.local_id is not None and str(row.person.local_id) == identity
            and row.status == "Local PSK available"
        ), None)
        if checked_user is None:
            error = "Select an enabled local user with a stored key and a winning deployment policy."
        else:
            try:
                inventory = profile_request(target, include_key_names=True)
                credential = LocalPsk.objects.select_related("identity").defer("ciphertext").filter(
                    identity_id=checked_user.person.local_id,
                ).first()
                if credential is None:
                    raise ProvisioningCheckError("The local key changed. Check FortiGate again.")
                addition = plan_key_addition(
                    target, checked_user.winner, checked_user.person, inventory, credential=credential,
                )
                if addition.create_group:
                    plan = approval_plan(target, checked_user, addition, credential, request.user)
                    if delivery.valid_recipient(credential.identity.email) and delivery.delivery_available():
                        email_recipient = credential.identity.email
                        plan["email_recipient"] = email_recipient
                        email_requested = credential.identity.first_key_email_recipient == email_recipient
                    approval = signing.dumps(plan, salt=PROVISIONING_APPROVAL_SALT)
            except (DiscoveryError, ProvisioningCheckError) as exc:
                error = str(exc)
    page = Paginator(rows, 50).get_page(request.GET.get("page"))
    return render(request, "infrastructure/sync_preview.html", {
        "target": target, "page": page, "show_users": show_users,
        "addition": addition, "checked_user": checked_user, "error": error, "approval": approval,
        "email_recipient": email_recipient, "email_requested": email_requested,
        "policies": policies, "selected_policy": selected_policy, "policy_url": policy_url,
        "policy_preview": policy_preview, "policy_counts": policy_counts, "remote_batches": remote_batches,
        "removal_review": removal_review, "large_removal_approval": large_removal_approval,
    })
