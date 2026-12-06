from django.contrib.auth.views import LogoutView
from django.urls import path

from accounts import backup_views, email_settings, operators, upgrade
from accounts.setup import provision_administrator
from credentials import delivery_views, regeneration_views
from credentials.views import edit_remote_psk, reset_local_psk, reset_remote_psk, reveal_local_psk, reveal_remote_psk
from directory import group_views, local_views
from directory import views as directory
from infrastructure import views as infrastructure
from taco.activity import activity
from taco.dashboard import dashboard
from taco.views import OperatorLogin, health

urlpatterns = [
    path("", directory.overview, name="directory"),
    path("dashboard/", dashboard, name="dashboard"),
    path("activity/", activity, name="activity"),
    path("operators/", operators.operators, name="operators"),
    path("operators/new/", operators.operator_edit, name="operator_new"),
    path("operators/administrators/new/", operators.operator_admin_new, name="operator_admin_new"),
    path("operators/administrators/<int:pk>/disable/", operators.operator_admin_disable, name="operator_admin_disable"),
    path("operators/password/", operators.operator_password, name="operator_password"),
    path("operators/<int:pk>/", operators.operator_edit, name="operator_edit"),
    path("settings/email/", email_settings.email_settings, name="email_settings"),
    path("settings/email/test/", email_settings.email_test, name="email_test"),
    path("settings/updates/", upgrade.updates, name="local_updates"),
    path("settings/backups/", backup_views.backup_settings, name="backup_settings"),
    path("settings/backups/<uuid:pk>/", backup_views.download, name="backup_download"),
    path("settings/wifi-delivery/", delivery_views.settings_page, name="psk_delivery_settings"),
    path("settings/wifi-delivery/test/", delivery_views.test_email, name="psk_delivery_test"),
    path("bulk-keys/", regeneration_views.jobs, name="psk_regeneration_jobs"),
    path("bulk-keys/local/preview/", regeneration_views.preview, {"kind": "local"}, name="preview_local_regeneration"),
    path("bulk-keys/remote/preview/", regeneration_views.preview, {"kind": "remote"}, name="preview_remote_regeneration"),
    path("bulk-keys/<uuid:pk>/", regeneration_views.job, name="psk_regeneration_job"),
    path("infrastructure/", infrastructure.infrastructure, name="infrastructure"),
    path("infrastructure/placement/", infrastructure.placement_preview, name="placement_preview"),
    path("infrastructure/fortigate/new/", infrastructure.target_connection, name="fortigate_new"),
    path("infrastructure/fortigate/<uuid:pk>/connection/", infrastructure.target_connection, name="fortigate_connection"),
    path("infrastructure/fortigate/<uuid:pk>/profile/", infrastructure.target_profile, name="fortigate_profile"),
    path("infrastructure/fortigate/<uuid:pk>/placement/", infrastructure.placement_preview, name="fortigate_placement"),
    path("infrastructure/fortigate/<uuid:pk>/sync-preview/", infrastructure.sync_preview, name="fortigate_sync_preview"),
    path("infrastructure/fortigate/<uuid:pk>/preview-schedule/", infrastructure.preview_schedule, name="fortigate_preview_schedule"),
    path("infrastructure/fortigate/<uuid:pk>/preview-schedule/<int:run_pk>/", infrastructure.preview_run, name="fortigate_preview_run"),
    path("infrastructure/<uuid:pk>/removal-threshold/", infrastructure.removal_threshold, name="fortigate_removal_threshold"),
    path("infrastructure/fortigate/<uuid:pk>/policies/", infrastructure.target_policies, name="fortigate_policies"),
    path("infrastructure/fortigate/<uuid:pk>/policies/new/", infrastructure.deployment_policy, name="deployment_policy_new"),
    path("infrastructure/fortigate/<uuid:pk>/policies/<int:policy_pk>/", infrastructure.deployment_policy, name="deployment_policy_edit"),
    path("remote-users/keys/generate/", directory.generate_remote_keys, name="generate_remote_keys"),
    path("remote-users/keys/<int:pk>/reveal/", reveal_remote_psk, name="reveal_remote_psk"),
    path("remote-users/keys/<int:pk>/send/", delivery_views.manual, {"remote": True}, name="send_remote_psk"),
    path("remote-users/<int:pk>/psk/", edit_remote_psk, name="edit_remote_psk"),
    path("remote-users/<int:pk>/psk/reset/", reset_remote_psk, name="reset_remote_psk"),
    path("remote-users/", directory.remote_users, name="remote_users"),
    path("directory/connections/add/", directory.add_connection, name="directory_connection_add"),
    path("directory/connections/sample/new/", directory.edit_connection, {"provider": "mock"}, name="directory_sample_new"),
    path("directory/connections/new/", directory.edit_connection, name="directory_connection_new"),
    path("directory/connections/<uuid:pk>/", directory.edit_connection, name="directory_connection_edit"),
    path("directory/connections/<uuid:pk>/schedule/", directory.sync_schedule, name="directory_sync_schedule"),
    path("sync/", directory.request_sync, name="sync"),
    path("policy/local/", local_views.local_preview, name="local_preview"),
    path("local-users/", local_views.local_users, name="local_users"),
    path("local-users/bulk/", local_views.local_user_bulk_edit, name="local_user_bulk_edit"),
    path("local-users/new/", local_views.local_user_edit, name="local_user_new"),
    path("local-users/<int:pk>/", local_views.local_user_edit, name="local_user_edit"),
    path("local-users/<int:pk>/psk/", local_views.local_user_edit, {"psk_only": True}, name="local_psk"),
    path("local-users/<int:pk>/psk/reveal/", reveal_local_psk, name="reveal_local_psk"),
    path("local-users/<int:pk>/psk/reset/", reset_local_psk, name="reset_local_psk"),
    path("local-users/keys/<int:pk>/send/", delivery_views.manual, {"remote": False}, name="send_local_psk"),
    path("user-groups/", group_views.user_groups, name="user_groups"),
    path("user-groups/add/", group_views.add_group, name="group_add"),
    path("user-groups/local/new/", group_views.local_group_edit, name="local_group_new"),
    path("user-groups/local/<int:pk>/", group_views.local_group_edit, name="local_group_edit"),
    path("user-groups/remote/new/", group_views.remote_group_edit, name="remote_group_new"),
    path("user-groups/remote/<int:pk>/membership/", group_views.remote_group_edit, name="remote_group_membership"),
    path("user-groups/remote/<int:pk>/", group_views.remote_group_edit, name="remote_group_edit"),
    path("local-users/groups/new/", group_views.local_group_edit),
    path("local-users/groups/<int:pk>/", group_views.local_group_edit),
    path("sign-in/", OperatorLogin.as_view(), name="login"),
    path("setup/", provision_administrator, name="setup"),
    path("setup/restore/", backup_views.restore, name="restore_backup"),
    path("sign-out/", LogoutView.as_view(), name="logout"),
    path("healthz/", health, name="health"),
]
