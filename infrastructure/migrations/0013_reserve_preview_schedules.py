from django.db import migrations


def reserve_existing_profile_schedules(apps, schema_editor):
    policy = apps.get_model("infrastructure", "DeploymentPolicy")
    schedule = apps.get_model("infrastructure", "FortiGatePreviewSchedule")
    alias = schema_editor.connection.alias
    scopes = policy.objects.using(alias).order_by().values("target_id", "origin", "vdom", "profile").distinct()
    for scope in scopes.iterator(chunk_size=500):
        schedule.objects.using(alias).get_or_create(**scope)


class Migration(migrations.Migration):
    dependencies = [("infrastructure", "0012_change_triggered_previews")]

    operations = [migrations.RunPython(reserve_existing_profile_schedules, migrations.RunPython.noop)]
