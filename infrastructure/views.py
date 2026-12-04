from collections import Counter
from tempfile import NamedTemporaryFile

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_safe

from taco.views import require_operator

from .eligibility import evaluate_policies
from .fortigate import DiscoveryError, create_profile, discover
from .forms import POLICY_SETTINGS, DeploymentPolicyForm, PlacementForm, policy_values
from .models import DeploymentPolicy, FortiGate, FortiGateProfileCreation
from .placement import plan_placement
from .target_forms import FortiGateForm, NewProfileForm
from .token import decrypt_token, encrypt_token


def require_infrastructure_admin(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied


@login_required
@never_cache
@require_safe
def infrastructure(request):
    require_infrastructure_admin(request)
    return render(request, "infrastructure/targets.html", {
        "targets": FortiGate.objects.defer("encrypted_token", "ca_pem", "inventory"),
    })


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
                    target.profile = ""
                target.save()
                messages.success(request, "FortiGate connection saved.")
                return redirect("fortigate_profile", pk=target.pk)
    return render(request, "infrastructure/connection.html", {"form": form, "target": instance})


@sensitive_variables("token")
def profile_request(target, name=None):
    token = decrypt_token(target)
    with NamedTemporaryFile(mode="w", encoding="ascii") as ca:
        if target.ca_pem:
            ca.write(target.ca_pem)
            ca.flush()
        ca_path = ca.name if target.ca_pem else None
        options = {"skip_certificate_validation": target.skip_certificate_validation}
        if name is not None:
            create_profile(target.origin, target.vdom, token, name, ca_path, **options)
            return None
        return discover(target.origin, target.vdom, token, ca_path, **options)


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
                    messages.success(request, "Profile scan complete.")
                    return redirect("fortigate_profile", pk=pk)
                if action == "select":
                    name = request.POST.get("profile")
                    if not any(row["name"] == name for row in target.inventory.get("profiles", [])):
                        raise DiscoveryError("Select a profile from the latest scan.")
                    target.profile = name
                    target.save(update_fields=["profile"])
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


def policies_for(target):
    return target.policies.filter(
        origin=target.origin, vdom=target.vdom, profile=target.profile,
    ).select_related("local_group", "remote_group__connection").defer(
        "remote_group__connection__encrypted_key",
    )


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
        profile = find_profile(target)
        if profile is None:
            messages.info(request, "Scan and select a profile before configuring a deployment policy.")
            return redirect("fortigate_profile", pk=pk)

        policies = policies_for(target)
        policy = get_object_or_404(policies, pk=policy_pk) if policy_pk else None
        form = DeploymentPolicyForm(
            request.POST if request.method == "POST" else None,
            policy=policy, target=target, target_profile=profile,
        )
        if form.is_valid():
            data = form.cleaned_data
            if policies.exclude(pk=policy_pk).filter(name=data["name"]).exists():
                form.add_error("name", "A policy with this name already exists on this profile.")
            else:
                group_type, group_id = data["user_group"].split(":")
                if policy is None:
                    policy = DeploymentPolicy(target=target, origin=target.origin, vdom=target.vdom, profile=target.profile)
                policy.name = data["name"]
                policy.priority = data["priority"]
                policy.local_group_id = int(group_id) if group_type == "local" else None
                policy.remote_group_id = int(group_id) if group_type == "remote" else None
                for name in POLICY_SETTINGS:
                    setattr(policy, name, data[name])
                policy.save()
                messages.success(request, "Deployment policy saved.")
                return redirect("fortigate_policies", pk=pk)

    return render(request, "infrastructure/policy.html", {
        "form": form, "target": target, "policy": policy,
    })


@login_required
@never_cache
@require_safe
def sync_preview(request, pk):
    require_infrastructure_admin(request)
    target = get_object_or_404(FortiGate.objects.defer("encrypted_token", "ca_pem"), pk=pk)
    if find_profile(target) is None:
        messages.info(request, "Scan and select a profile before previewing PSK sync.")
        return redirect("fortigate_profile", pk=pk)

    rows = evaluate_policies(policies_for(target))
    counts = Counter(row.status for row in rows)
    page = Paginator(rows, 50).get_page(request.GET.get("page"))
    return render(request, "infrastructure/sync_preview.html", {
        "target": target, "page": page, "counts": sorted(counts.items()),
    })
