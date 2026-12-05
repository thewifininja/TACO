from django.conf import settings
from django.db import models


class AdministratorSetup(models.Model):
    completed = models.BooleanField(default=False)


class OperatorActivity(models.Model):
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    occurred_at = models.DateTimeField(auto_now_add=True, db_index=True)
    action = models.CharField(max_length=100)
    subject = models.CharField(max_length=255)
    detail = models.CharField(max_length=255, blank=True)
    administrator_only = models.BooleanField(default=False)
    status = models.CharField(max_length=10, choices=[("succeeded", "Succeeded"), ("failed", "Failed")], default="succeeded")
