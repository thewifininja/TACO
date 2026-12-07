from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import DirectoryConnection
from .sync import queue_sync


def queue_due():
    now = timezone.now()
    due = DirectoryConnection.objects.filter(
        enabled=True, sync_interval_minutes__isnull=False, next_sync_at__lte=now,
    ).order_by("next_sync_at", "pk")
    queued = False
    for pk in list(due.values_list("pk", flat=True)):
        with transaction.atomic():
            connection = due.select_for_update().filter(pk=pk).first()
            if connection is None:
                continue
            _, created = queue_sync(None, connection.source, scheduled=True)
            connection.next_sync_at = now + timedelta(minutes=connection.sync_interval_minutes)
            connection.save(update_fields=["next_sync_at"])
            queued |= created
    return queued
