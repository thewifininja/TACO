import re

from django.conf import settings
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Max, Q
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from taco.views import require_operator

from .connection_forms import GoogleConnectionForm, SampleConnectionForm
from .connection_key import seal
from .connections import invalidate_active_syncs
from .forms import PreviewForm
from .google_workspace import SCOPES
from .models import DirectoryConnection, Identity, SyncRun
from .policy import evaluate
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
        "preview_url": source_url("preview", connection, builtin=builtin),
        "sync_url": source_url("sync", connection, builtin=builtin),
        "remote_users_url": source_url("remote_users", connection, builtin=builtin),
    }


@login_required
@never_cache
@require_safe
def overview(request):
    require_operator(request)
    connection = requested_connection(request)
    builtin = request.GET.get("source") == "builtin"
    context = source_context(connection, builtin=builtin)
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
def preview(request):
    require_operator(request)
    connection = requested_connection(request)
    snapshot = latest_success(connection.source if connection else None)
    form = None
    results = None
    if snapshot:
        form = PreviewForm(snapshot, request.POST if request.method == "POST" else None)
        if form.is_valid():
            selected = {key: value for key, value in form.cleaned_data.items() if key != "revision"}
            results = evaluate(snapshot, **selected)

    return render(request, "directory/preview.html", {
        **source_context(connection, builtin=connection is None),
        "snapshot": snapshot,
        "form": form,
        "results": results,
        "eligible_count": sum(result.eligible for result in (results or ())),
    })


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
            DirectoryConnection.Provider.MOCK: "directory_sample_new",
        }
        return redirect(routes[form.cleaned_data["provider"]])
    return render(request, "directory/connection_type.html", {"form": form})


@login_required
@never_cache
@require_safe
def remote_users(request):
    require_operator(request)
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
        Identity.objects.filter(run_id__in=revisions)
        .select_related("run", "org_unit").prefetch_related("groups").order_by("email", "pk")
    )
    query = request.GET.get("q", "").strip()[:150]
    if query:
        identities = identities.filter(Q(email__icontains=query) | Q(display_name__icontains=query))
    page = Paginator(identities, 50).get_page(request.GET.get("page"))
    rows = [(identity, names[identity.run.source]) for identity in page]
    return render(request, "directory/remote_users.html", {
        **context, "rows": rows, "page": page, "query": query, "builtin": builtin,
    })


@login_required
@never_cache
@sensitive_post_parameters()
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
        form_class = SampleConnectionForm if sample else GoogleConnectionForm
        form = form_class(
            request.POST if request.method == "POST" else None,
            request.FILES if request.method == "POST" else None,
            instance=instance,
        )
        if form.is_valid():
            connection = form.save(commit=False)
            connection.provider = provider
            try:
                key = form.cleaned_data.get("service_account_key")
                if key is not None:
                    connection.encrypted_key = seal(connection.pk, key)
            except DirectoryImportError as error:
                form.add_error("service_account_key", str(error))
            else:
                connection.save()
                if instance and {"subject", "enabled", "service_account_key"}.intersection(form.changed_data):
                    invalidate_active_syncs(connection)
                messages.success(request, "Directory connection saved.")
                return HttpResponseRedirect(source_url("directory", connection))

    return render(request, "directory/connection_form.html", {
        "form": form,
        "connection": instance,
        "sample": sample,
        "scopes": SCOPES,
        "cancel_url": source_url("directory", instance),
    })
