from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_safe

from accounts.activity import record_activity
from infrastructure.models import DeploymentPolicy
from taco.list_forms import OperatorListFilter
from taco.views import require_operator

from . import deletion
from .group_forms import GroupTypeForm, LocalGroupForm, RemoteMembershipRuleForm, RemoteUserGroupForm
from .local_views import save_form
from .membership import (
    MembershipError, application_is_current, apply_preview, available_snapshot, build_plan, matching_snapshot,
    preview_token, revision_payload,
)
from .models import DirectoryConnection, LocalGroup, RemoteGroupRule, RemoteUserGroup


@login_required
@never_cache
@require_safe
def user_groups(request):
    require_operator(request)
    filters = OperatorListFilter(request.GET, placeholder="Search groups and sources", columns=[
        ("name", "Filter by group name", None),
        ("kind", "Filter by group type", [("", "All types"), ("local", "Local"), ("remote", "Remote")]),
        ("source_name", "Filter by source name", None),
        ("membership", "Filter by membership", [
            ("", "All memberships"), ("manual", "Manual"), ("mapped", "Mapped"), ("unmapped", "Mapping not configured"),
        ]),
    ])
    context = filters.table_context()
    values = filters.cleaned_data
    local = LocalGroup.objects.annotate(member_count=Count("identities"))
    remote = RemoteUserGroup.objects.select_related("connection", "rule").defer("connection__encrypted_key").annotate(
        member_count=Count("members"),
    )
    if search := values.get("search"):
        local = local.filter(name__icontains=search)
        remote = remote.filter(Q(name__icontains=search) | Q(connection__name__icontains=search))
    if name := values.get("name"):
        local = local.filter(name__icontains=name)
        remote = remote.filter(name__icontains=name)
    if source := values.get("source_name"):
        local = local.none()
        remote = remote.filter(connection__name__icontains=source)
    kind = values.get("kind")
    membership = values.get("membership")
    if kind == "remote" or membership in {"mapped", "unmapped"}:
        local = local.none()
    if kind == "local" or membership == "manual":
        remote = remote.none()
    if membership in {"mapped", "unmapped"}:
        remote = remote.filter(rule__isnull=membership == "unmapped")
    return render(request, "directory/user_groups.html", {
        **context, "local_groups": list(local), "remote_groups": list(remote),
    })


@login_required
@never_cache
@require_safe
def add_group(request):
    require_operator(request)
    form = GroupTypeForm(request.GET if request.GET else None)
    if form.is_valid():
        route = "local_group_new" if form.cleaned_data["group_type"] == "local" else "remote_group_new"
        return redirect(route)
    return render(request, "directory/group_type.html", {"form": form})


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def local_group_edit(request, pk=None):
    require_operator(request)
    groups = LocalGroup.objects.select_for_update() if request.method == "POST" else LocalGroup.objects.all()
    group = get_object_or_404(groups, pk=pk) if pk is not None else None
    form = LocalGroupForm(request.POST if request.method == "POST" else None, instance=group)
    if save_form(form, request, "Local group saved.", after_save=lambda saved: record_activity(
        request.user, "Local group saved", saved.name,
    ) if form.has_changed() else None):
        return redirect("user_groups")
    return render(request, "directory/group_edit.html", {
        "form": form, "group": group, "title": "Edit local group" if group else "Add local group",
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def remote_group_edit(request, pk=None):
    require_operator(request)
    groups = RemoteUserGroup.objects.select_related("connection").defer("connection__encrypted_key")
    action = request.POST.get("action") if request.method == "POST" else None
    details_post = request.method == "POST" and action is None
    if details_post:
        groups = groups.select_for_update(of=("self",))
    group = get_object_or_404(groups, pk=pk) if pk is not None else None
    form = RemoteUserGroupForm(request.POST if details_post else None, instance=group)
    if save_form(form, request, "Remote group saved.", after_save=lambda saved: record_activity(
        request.user, "Remote group saved", saved.name,
    ) if form.has_changed() else None):
        url = reverse("remote_group_edit", args=[form.instance.pk])
        return redirect(url if group else f"{url}#membership")
    if group:
        membership = remote_membership_context(request, group, action)
        if not isinstance(membership, dict):
            return membership
        return render(request, "directory/remote_membership.html", {
            **membership, "group": group, "details_form": form,
        })
    return render(request, "directory/group_edit.html", {
        "form": form, "title": "Add remote group",
        "needs_source": not DirectoryConnection.objects.exists(),
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def delete_group(request, pk, *, remote=False):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    model = RemoteUserGroup if remote else LocalGroup
    field = "remote_group" if remote else "local_group"
    return deletion.confirm(
        request, queryset=model.objects.all(), pk=pk, label="remote group" if remote else "local group",
        subject="name", description="This permanently removes the group and its memberships from TACO. Member accounts and their stored keys stay available.",
        edit_route="remote_group_edit" if remote else "local_group_edit", destination="user_groups",
        delete=model.delete, policies=lambda group: DeploymentPolicy.objects.filter(**{field: group}),
    )


def remote_membership_context(request, group, action):
    snapshot = matching_snapshot(group)
    rule = RemoteGroupRule.objects.filter(group=group).first()
    form = RemoteMembershipRuleForm(snapshot, rule) if snapshot else None
    error = None

    if action is not None:
        membership_url = reverse("remote_group_edit", args=[group.pk]) + "#membership"
        if action == "save" and snapshot:
            form = RemoteMembershipRuleForm(snapshot, rule, request.POST)
            if form.is_valid():
                data = form.cleaned_data
                with transaction.atomic():
                    locked_group = RemoteUserGroup.objects.select_for_update().get(pk=group.pk)
                    current = RemoteGroupRule.objects.filter(group=locked_group).first()
                    if current is None:
                        current = RemoteGroupRule(group=locked_group)
                    else:
                        current.revision += 1
                    current.source_group_id = data["group"].external_id if data["group"] else ""
                    current.source_ou_id = data["org_unit"].external_id if data["org_unit"] else ""
                    current.include_descendants = bool(data["org_unit"] and data["include_descendants"])
                    current.save()
                    record_activity(request.user, "Membership mapping saved", group.name, detail=group.connection.name)
                messages.success(request, "Mapping saved. Review the preview before applying it.")
                return redirect(membership_url)
        elif action == "apply":
            try:
                plan = apply_preview(group, request.user, request.POST.get("preview_token", ""))
            except MembershipError as exc:
                error = str(exc)
            else:
                messages.success(request, f"Membership applied. Added {len(plan.added)} and removed {len(plan.removed)}.")
                return redirect(membership_url)
        elif action not in {"save", "apply"}:
            return HttpResponseBadRequest()

    plan = None
    token = None
    blocked = None
    latest_apply = group.applications.order_by("-pk").first()
    if rule and snapshot:
        revision = revision_payload(group, rule, snapshot)
        try:
            plan = build_plan(group, rule, snapshot)
            if available_snapshot(group.connection).pk != snapshot.pk:
                raise MembershipError("The source changed. Refresh the preview.")
            if not application_is_current(latest_apply, rule, snapshot):
                token = preview_token(revision)
        except MembershipError as exc:
            blocked = str(exc)

    changes = []
    if plan:
        changes = [(identity, label) for label, identities in (
            ("Add", plan.added), ("Remove", plan.removed), ("Keep", plan.kept),
        ) for identity in identities]
    page = Paginator(changes, 50).get_page(request.GET.get("page"))
    return {
        "form": form, "plan": plan,
        "error": error, "blocked": blocked, "preview_token": token, "page": page,
        "latest_apply": latest_apply, "member_count": group.members.count(),
    }
