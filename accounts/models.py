from django.db import models


class AdministratorSetup(models.Model):
    completed = models.BooleanField(default=False)
