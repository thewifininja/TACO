import re
from datetime import timedelta

from django.conf import settings
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Max, Q
from django.utils import timezone
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from accounts.activity import record_activity
from credentials import psk, regeneration, remote_psk
from credentials.forms import PskGenerationSettingsForm
from credentials.models import RemotePsk
from infrastructure.preview_events import active_policies, queue_profiles
from taco.list_forms import OperatorListFilter
from taco.schedule_forms import IntervalForm
from taco.views import require_operator

from . import deletion
from .connection_forms import EntraConnectionForm, GoogleConnectionForm, SampleConnectionForm
from .connection_key import seal
from .connections import invalidate_active_syncs
from .google_workspace import SCOPES
from .models import DirectoryConnection, Identity, SyncRun
from .providers import DirectoryImportError
from .sync import ACTIVE_STATES, latest_success, queue_sync


def requested_connection(request, *, lock=False):
    source = request.GET.get("source")
    if not source or source == "builtin":
        return None
    if not re.fullmatch(r"[0-9a-f]{32}", source):
        raise Http404
    connections = DirectoryConnection.objects.defer("encrypted_key")
    if lock:
        connections = connections.select_for_update()
    return get_object_or_404(connections, pk=source)


def source_url(route, connection, *, builtin=False):
    url = reverse(route)
    if builtin:
        return f"{url}?source=builtin"
    return f"{url}?source={connection.source}" if connection else url


def source_context(connection, *, builtin=False):
    return {
        "connection": connection,
        "connections": DirectoryConnection.objects.defer("encrypted_key"),
        "default_source_label": "Google Workspace (deployment)" if settings.WORKSPACE_CUSTOMER else "Mock directory",
        "deployment_source_configured": bool(settings.WORKSPACE_CUSTOMER),
        "overview_url": source_url("directory", connection, builtin=builtin),
        "sync_url": source_url("sync", connection, builtin=builtin),
        "remote_users_url": source_url("remote_users", connection, builtin=builtin),
    }


class SourceScheduleForm(IntervalForm):
    prepare_on_sync = forms.BooleanField(label="Apply group mappings and generate missing keys after each sync", required=False)
    compact_old_snapshots = forms.BooleanField(label="Compact directory snapshots older than the last two successful syncs", required=False)


@login_required
@never_cache
@require_safe
def overview(request):
    require_operator(request)
    connection = requested_connection(request)
    builtin = request.GET.get("source") == "builtin"
    context = source_context(connection, builtin=builtin)
    filters = OperatorListFilter(request.GET, placeholder="Search remote sources", columns=[
        ("name", "Filter by source name", None),
        ("provider", "Filter by provider", [("", "All providers"), *DirectoryConnection.Provider.choices]),
        ("status", "Filter by status", [("", "All statuses"), ("enabled", "Enabled"), ("disabled", "Disabled")]),
    ])
    context.update(filters.table_context())
    values = filters.cleaned_data
    connections = context["connections"]
    provider = values.get("provider")
    status = values.get("status")
    name = values.get("name")
    search = values.get("search")
    default_label = context["default_source_label"]
    show_deployment = context["deployment_source_configured"]
    if name:
        connections = connections.filter(name__icontains=name)
        show_deployment = show_deployment and name.casefold() in default_label.casefold()
    if search:
        matching_providers = [
            key for key, label in DirectoryConnection.Provider.choices if search.casefold() in label.casefold()
        ]
        connections = connections.filter(Q(name__icontains=search) | Q(provider__in=matching_providers))
        show_deployment = show_deployment and search.casefold() in default_label.casefold()
    if provider:
        connections = connections.filter(provider=provider)
        show_deployment = show_deployment and provider == DirectoryConnection.Provider.GOOGLE
    if status:
        connections = connections.filter(enabled=status == "enabled")
        show_deployment = show_deployment and status == "enabled"
    connections = list(connections)
    visible_sources = [candidate.source for candidate in connections]
    if show_deployment:
        visible_sources.append(settings.DIRECTORY_SOURCE)
    latest_successes = (
        SyncRun.objects.filter(source__in=visible_sources, status=SyncRun.Status.SUCCEEDED)
        .order_by().values("source").annotate(latest=Max("pk")).values("latest")
    )
    last_success = dict(SyncRun.objects.filter(pk__in=latest_successes).values_list("source", "finished_at"))
    context.update(
        connections=connections, show_deployment=show_deployment,
        source_count=len(connections) + int(show_deployment),
        source_rows=[(candidate, last_success.get(candidate.source)) for candidate in connections],
        deployment_last_success=last_success.get(settings.DIRECTORY_SOURCE),
    )
    if not connection and not builtin:
        return render(request, "directory/overview.html", context)

    source = connection.source if connection else settings.DIRECTORY_SOURCE
    snapshot = latest_success(source)
    history = list(
        SyncRun.objects.filter(source=source).select_related("requested_by").order_by("-pk")[:20]
    )
    counts = None
    if snapshot:
        counts = (
            (snapshot.identities.count(), "Identities"),
            (snapshot.groups.count(), "Groups"),
            (snapshot.org_units.count(), "Organizational units"),
        )
    return render(request, "directory/overview.html", {
        **context,
        "selected_source": True,
        "snapshot": snapshot,
        "history": history,
        "sync_active": bool(history and history[0].status in ACTIVE_STATES),
        "counts": counts,
    })


@login_required
@require_POST
def request_sync(request):
    require_operator(request)
    with transaction.atomic():
        connection = requested_connection(request, lock=True)
        if connection and not connection.enabled:
            messages.error(request, "Enable this directory connection before syncing.")
        else:
            _, created = queue_sync(request.user, connection.source if connection else None)
            if created:
                messages.success(request, "Directory sync queued.")
            else:
                messages.info(request, "A directory sync is already queued or running.")
    return HttpResponseRedirect(source_url(
        "directory", connection, builtin=request.GET.get("source") == "builtin",
    ))


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def sync_schedule(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    connections = DirectoryConnection.objects.defer("encrypted_key")
    if request.method == "POST":
        connections = connections.select_for_update()
    connection = get_object_or_404(connections, pk=pk)
    form = SourceScheduleForm(
        request.POST if request.method == "POST" else None,
        initial={
            "interval_minutes": connection.sync_interval_minutes, "prepare_on_sync": connection.prepare_on_sync,
            "compact_old_snapshots": connection.compact_old_snapshots,
        },
    )
    if form.is_valid():
        interval = form.cleaned_data["interval_minutes"]
        if interval != connection.sync_interval_minutes:
            connection.sync_interval_minutes = interval
            connection.next_sync_at = timezone.now() + timedelta(minutes=interval) if interval else None
            connection.save(update_fields=["sync_interval_minutes", "next_sync_at"])
            record_activity(request.user, "Directory sync schedule changed", connection.name)
        if connection.prepare_on_sync != form.cleaned_data["prepare_on_sync"]:
            connection.prepare_on_sync = form.cleaned_data["prepare_on_sync"]
            connection.save(update_fields=["prepare_on_sync"])
            if connection.prepare_on_sync and connection.enabled:
                queue_sync(request.user, connection.source)
            record_activity(request.user, "Directory automation changed", connection.name, administrator_only=True)
        if connection.compact_old_snapshots != form.cleaned_data["compact_old_snapshots"]:
            connection.compact_old_snapshots = form.cleaned_data["compact_old_snapshots"]
            connection.save(update_fields=["compact_old_snapshots"])
            record_activity(request.user, "Directory snapshot retention changed", connection.name, administrator_only=True)
        messages.success(request, "Directory sync settings saved.")
        return HttpResponseRedirect(source_url("directory", connection) + "#source-details")
    return render(request, "directory/sync_schedule.html", {"connection": connection, "form": form})


@login_required
@never_cache
@require_safe
def add_connection(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied

    form = forms.Form(request.GET if request.GET else None)
    form.fields["provider"] = forms.ChoiceField(
        label="Remote identity source type",
        choices=[("", "Select a source type"), *DirectoryConnection.Provider.choices],
    )
    if form.is_valid():
        routes = {
            DirectoryConnection.Provider.GOOGLE: "directory_connection_new",
            DirectoryConnection.Provider.ENTRA: "directory_entra_new",
            DirectoryConnection.Provider.MOCK: "directory_sample_new",
        }
        return redirect(routes[form.cleaned_data["provider"]])
    return render(request, "directory/connection_type.html", {"form": form})


@login_required
@never_cache
@require_POST
def generate_remote_keys(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    connection = requested_connection(request)
    if request.GET.get("source") == "builtin":
        raise Http404
    sources = DirectoryConnection.objects.defer("encrypted_key")
    if connection:
        sources = sources.filter(pk=connection.pk)
    else:
        sources = sources.exclude(provider=DirectoryConnection.Provider.MOCK)
    try:
        issued, skipped = remote_psk.issue_missing(sources, request.user)
    except psk.PskError as error:
        messages.error(request, str(error))
    else:
        messages.success(request, f"Generated {issued} new remote Wi-Fi keys. Existing keys were preserved.")
        if skipped:
            messages.info(request, f"Skipped {skipped} sources without a current successful sync or with sync disabled.")
    return HttpResponseRedirect(source_url("remote_users", connection))


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def remote_users(request):
    require_operator(request)
    if request.method == "POST" and not request.user.is_superuser:
        raise PermissionDenied
    connection = requested_connection(request)
    builtin = request.GET.get("source") == "builtin"
    context = source_context(connection, builtin=builtin)
    names = {item.source: item.name for item in context["connections"]}
    if builtin or settings.WORKSPACE_CUSTOMER:
        names[settings.DIRECTORY_SOURCE] = context["default_source_label"]
    sources = [connection.source] if connection else [settings.DIRECTORY_SOURCE] if builtin else names
    revisions = (
        SyncRun.objects.filter(status=SyncRun.Status.SUCCEEDED, source__in=sources)
        .order_by().values("source").annotate(latest=Max("pk")).values("latest")
    )
    identities = (
        Identity.objects.managed().filter(run_id__in=revisions)
        .select_related("run", "org_unit").prefetch_related("groups").order_by("email", "pk")
    )
    filters = OperatorListFilter(request.GET, placeholder="Search users, OUs, and groups", search_name="q", columns=[
        ("user", "Filter by name or email", None),
        ("source", "Filter by source", [
            ("", "All configured sources"),
            *((item.source, item.name) for item in context["connections"]),
            ("builtin", context["default_source_label"]),
        ]),
        ("ou", "Filter by OU path", None),
        ("group", "Filter by group name or email", None),
        ("status", "Filter by status", [
            ("", "All statuses"), ("active", "Active"), ("suspended", "Suspended or archived"),
        ]),
    ])
    table_context = filters.table_context()
    values = filters.cleaned_data
    if query := values.get("q"):
        identities = identities.filter(
            Q(email__icontains=query) | Q(display_name__icontains=query)
            | Q(org_unit__path__icontains=query) | Q(groups__email__icontains=query) | Q(groups__name__icontains=query),
        ).distinct()
    if user := values.get("user"):
        identities = identities.filter(Q(email__icontains=user) | Q(display_name__icontains=user))
    if ou := values.get("ou"):
        identities = identities.filter(org_unit__path__icontains=ou)
    if group := values.get("group"):
        identities = identities.filter(Q(groups__email__icontains=group) | Q(groups__name__icontains=group)).distinct()
    if status := values.get("status"):
        identities = identities.filter(suspended=status == "suspended")
    page = Paginator(identities, 50).get_page(request.GET.get("page"))
    rows = [(identity, names[identity.run.source]) for identity in page]
    access = request.key_access
    show_keys = False
    can_reveal_key = request.user.is_superuser or bool(access and access.reveal_remote)
    showing_saved_keys = False
    generate_url = None
    key_sources = []
    if (request.user.is_superuser or (access and access.remote)) and not builtin:
        key_sources = [
            item for item in context["connections"]
            if (item.pk == connection.pk if connection is not None else access or item.provider != DirectoryConnection.Provider.MOCK)
        ]
        if key_sources:
            show_keys = True
            if request.user.is_superuser:
                generate_url = source_url("generate_remote_keys", connection)
            keys = {
                (connection_id.hex, external_id): pk
                for pk, connection_id, external_id in RemotePsk.objects.filter(
                    connection_id__in=[item.pk for item in key_sources],
                    external_id__in=[identity.external_id for identity, _ in rows],
                ).values_list("pk", "connection_id", "external_id")
            }
            enabled_sources = {item.source for item in key_sources if item.enabled}
            latest_run_ids = set(
                SyncRun.objects.filter(source__in=enabled_sources).order_by().values("source")
                .annotate(latest=Max("pk")).values_list("latest", flat=True)
            )
            for identity, _ in rows:
                active = identity.run.source in enabled_sources and not identity.suspended
                identity.can_edit_key = active and identity.run_id in latest_run_ids
                identity.can_reveal_key = active and can_reveal_key
                identity.remote_key_id = keys.get((identity.run.source, identity.external_id))
            showing_saved_keys = any(
                identity.remote_key_id and identity.can_reveal_key and not identity.can_edit_key
                for identity, _ in rows
            )
    if request.method == "POST":
        if request.POST.get("action") != "preview_regeneration":
            return render(request, "400.html", status=400)
        matching_keys = set()
        for item in key_sources:
            matching_users = identities.filter(run__source=item.source, suspended=False)
            matching_keys.update(RemotePsk.objects.filter(
                connection=item, external_id__in=matching_users.values("external_id"),
            ).values_list("pk", flat=True))
        try:
            job = regeneration.create_remote_preview(request.user, matching_keys)
        except regeneration.RegenerationError as error:
            messages.error(request, str(error))
            return HttpResponseRedirect(request.get_full_path())
        return redirect("psk_regeneration_job", pk=job.pk)
    return render(request, "directory/remote_users.html", {
        **context, **table_context, "rows": rows, "page": page, "generate_url": generate_url, "show_keys": show_keys,
        "can_reveal_key": can_reveal_key, "showing_saved_keys": showing_saved_keys,
    })


@login_required
@never_cache
@sensitive_post_parameters()
@sensitive_variables("key", "form")
@require_http_methods(["GET", "HEAD", "POST"])
def edit_connection(request, pk=None, provider=DirectoryConnection.Provider.GOOGLE):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied

    with transaction.atomic():
        instance = None
        if pk is not None:
            connections = DirectoryConnection.objects.defer("encrypted_key")
            if request.method == "POST":
                connections = connections.select_for_update()
            instance = get_object_or_404(connections, pk=pk)
            provider = instance.provider

        sample = provider == DirectoryConnection.Provider.MOCK
        entra = provider == DirectoryConnection.Provider.ENTRA
        form_class = {
            DirectoryConnection.Provider.MOCK: SampleConnectionForm,
            DirectoryConnection.Provider.ENTRA: EntraConnectionForm,
            DirectoryConnection.Provider.GOOGLE: GoogleConnectionForm,
        }[provider]
        form = form_class(
            request.POST if request.method == "POST" else None,
            request.FILES if request.method == "POST" else None,
            instance=instance,
        )
        generation_form = None
        if not sample:
            generation_post = request.POST if "psk-generation_style" in request.POST else None
            generation_form = PskGenerationSettingsForm(
                generation_post, initial=instance.psk_generation_settings if instance else None, prefix="psk",
            )
        generation_valid = generation_form is None or not generation_form.is_bound or generation_form.is_valid()
        if form.is_valid() and generation_valid:
            connection = form.save(commit=False)
            connection.provider = provider
            if generation_form and generation_form.is_bound:
                connection.psk_generation_settings = generation_form.cleaned_data
            try:
                secret_field = "client_secret" if entra else "service_account_key"
                key = form.cleaned_data.get(secret_field)
                if key:
                    if entra:
                        key = key.encode()
                    connection.encrypted_key = seal(connection.pk, key)
            except DirectoryImportError as error:
                form.add_error(secret_field, str(error))
            else:
                connection.save()
                if form.has_changed() or (generation_form and generation_form.has_changed()):
                    record_activity(request.user, "Remote source settings saved", connection.name, administrator_only=True)
                if instance and {"subject", "enabled", "service_account_key", "client_id", "client_secret"}.intersection(form.changed_data):
                    invalidate_active_syncs(connection)
                if instance and {"enabled", "name"}.intersection(form.changed_data):
                    queue_profiles(active_policies().filter(remote_group__connection=connection))
                messages.success(request, "Directory connection saved.")
                return HttpResponseRedirect(source_url("directory", connection))

    return render(request, "directory/connection_form.html", {
        "form": form,
        "connection": instance,
        "sample": sample,
        "entra": entra,
        "scopes": SCOPES,
        "generate_form": generation_form,
        "cancel_url": source_url("directory", instance),
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def delete_connection(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    return deletion.confirm(
        request, queryset=DirectoryConnection.objects.defer("encrypted_key"), pk=pk,
        label="remote user source", subject="name",
        description=("This permanently removes this source, its sync history, imported users, mapped groups, "
                     "and stored Wi-Fi keys from TACO. Your external directory is unaffected."),
        edit_route="directory_connection_edit", destination="directory", placements=deletion.source_placements,
        policies=deletion.source_policies, delete=deletion.delete_source,
    )


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def delete_remote_user(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    identities = Identity.objects.managed().select_related("run")
    identity = get_object_or_404(identities, pk=pk)
    source = identity.run.source
    source_id = deletion.source_connection_id(source)
    source_url_value = f"{reverse('remote_users')}?source={source if source_id else 'builtin'}"
    return deletion.confirm(
        request, queryset=identities, pk=pk, label="remote user", subject="email",
        description=("This removes the user's Wi-Fi key and TACO group memberships. Future syncs will keep this account "
                     "out of TACO. The account in the external directory is unaffected."),
        cancel_url=source_url_value, destination=lambda _: source_url_value, source_id=source_id,
        placements=deletion.remote_placements, delete=deletion.delete_remote,
    )
