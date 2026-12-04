from django.conf import settings
from django.db import models


class LocalPsk(models.Model):
    identity = models.OneToOneField(
        "directory.LocalIdentity", on_delete=models.PROTECT, related_name="psk"
    )
    ciphertext = models.BinaryField(editable=False)
    key_fingerprint = models.CharField(max_length=64, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    revision = models.PositiveIntegerField(default=1)


class PskEvent(models.Model):
    class Action(models.TextChoices):
        GENERATED = "generated", "Generated"
        MANUAL = "manual", "Entered manually"
        REVEALED = "revealed", "Revealed"

    credential = models.ForeignKey(LocalPsk, on_delete=models.PROTECT, related_name="events")
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    action = models.CharField(choices=Action, max_length=10)
    occurred_at = models.DateTimeField(auto_now_add=True)
