from django.db import migrations


def initialize_setup(apps, schema_editor):
    user = apps.get_model("auth", "User")
    setup = apps.get_model("accounts", "AdministratorSetup")
    database = schema_editor.connection.alias
    setup.objects.using(database).create(
        pk=1, completed=user.objects.using(database).filter(is_staff=True).exists()
    )


class Migration(migrations.Migration):
    dependencies = [("accounts", "0001_initial"), ("auth", "0012_alter_user_first_name_max_length")]

    operations = [migrations.RunPython(initialize_setup, migrations.RunPython.noop)]
