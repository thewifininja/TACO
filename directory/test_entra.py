from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from uuid import UUID

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from credentials.models import RemotePsk

from .connections import ManagedDirectory
from .entra import GRAPH
from .models import DirectoryConnection, RemoteGroupRule, RemoteUserGroup, SyncRun
from .sync import latest_success, process_one, queue_sync


TENANT = UUID(int=1)
APP = UUID(int=2)
ACTIVE = str(UUID(int=3))
DISABLED = str(UUID(int=4))
GROUP = str(UUID(int=5))
DEVICE = str(UUID(int=6))


def reply(document, status=200):
    return Mock(status_code=status, headers={}, **{"json.return_value": document})


class EntraSyncTests(TestCase):
    def setUp(self):
        temporary = Path(self.enterContext(TemporaryDirectory()))
        directory_key = temporary / "directory.key"
        psk_key = temporary / "psk.key"
        directory_key.write_text("4d" * 32)
        psk_key.write_text("c1" * 32)
        self.enterContext(self.settings(DIRECTORY_KEY_FILE=directory_key, PSK_KEY_FILE=psk_key))
        self.admin = get_user_model().objects.create_superuser("entra-admin")
        self.client.force_login(self.admin)
        self.add_url = reverse("directory_entra_new")
        self.config = {
            "name": "Entra pilot", "tenant_id": TENANT, "client_id": APP,
            "client_secret": "fixture-credential", "enabled": "on",
        }
        self.assertRedirects(
            self.client.get(reverse("directory_connection_add"), {"provider": "entra"}), self.add_url,
        )
        response = self.client.post(self.add_url, self.config)
        self.source = DirectoryConnection.objects.get(provider=DirectoryConnection.Provider.ENTRA)
        self.assertRedirects(response, f"/?source={self.source.source}")

    def sync(self, replies):
        queue_sync(self.admin, self.source.source)
        with patch("directory.entra.requests.Session") as session:
            client = session.return_value.__enter__.return_value
            client.headers = {}
            client.request.side_effect = replies
            self.assertTrue(process_one(ManagedDirectory(self.source.pk), source=self.source.source))
        return client

    def test_source_imports_maps_and_issues_keys_after_a_complete_sync(self):
        source = self.source
        self.assertNotIn(b"fixture-credential", bytes(source.encrypted_key))
        self.assertNotContains(self.client.get(reverse("directory_connection_edit", args=[source.pk])), "fixture-credential")
        self.assertRedirects(self.client.post(reverse("directory_connection_edit", args=[source.pk]), {
            **self.config, "tenant_id": UUID(int=99), "client_secret": "",
        }), f"/?source={source.source}")
        source.refresh_from_db()
        self.assertEqual(source.tenant_id, TENANT)
        source.prepare_on_sync = True
        source.save(update_fields=["prepare_on_sync"])
        mapped = RemoteUserGroup.objects.create(name="Wireless access", connection=source)
        RemoteGroupRule.objects.create(group=mapped, source_group_id=GROUP)
        client = self.sync([
            reply({"access_token": "fixture-token"}),
            reply({"value": [{"id": ACTIVE, "displayName": "Wi-Fi Guest", "mail": None, "accountEnabled": True}],
                   "@odata.nextLink": f"{GRAPH}/v1.0/users?$skiptoken=next"}),
            reply({"value": [{"id": DISABLED, "displayName": "Disabled Guest",
                              "mail": "disabled@example.test", "accountEnabled": False}]}),
            reply({"value": [{"id": GROUP, "displayName": "Wireless Security", "mail": None}]}),
            reply({"responses": [{"id": GROUP, "status": 429, "headers": {"Retry-After": "0"}}]}),
            reply({"responses": [{"id": GROUP, "status": 200, "body": {
                "value": [{"id": ACTIVE}, {"id": DEVICE}],
                "@odata.nextLink": f"{GRAPH}/v1.0/groups/{GROUP}/members?$skiptoken=next",
            }}]}),
            reply({"responses": [{"id": GROUP, "status": 200, "body": {"value": [{"id": DISABLED}]}}]}),
        ])
        auth = client.request.call_args_list[0]
        self.assertEqual(auth.args, ("POST", f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"))
        self.assertEqual(auth.kwargs["data"]["client_secret"], "fixture-credential")
        self.assertEqual(client.headers["Authorization"], "Bearer fixture-token")
        self.assertEqual(client.request.call_args.kwargs["json"]["requests"][0]["url"],
                         f"/groups/{GROUP}/members?$skiptoken=next")
        snapshot = latest_success(source.source)
        self.assertEqual(str(snapshot.groups.get()), "Wireless Security")
        self.assertEqual(snapshot.groups.get().email, "")
        self.assertEqual(snapshot.identities.get(external_id=ACTIVE).email, "")
        self.assertTrue(snapshot.identities.get(external_id=DISABLED).suspended)
        self.assertEqual(mapped.members.get().identity.external_id, ACTIVE)
        self.assertEqual(RemotePsk.objects.get(connection=source).external_id, ACTIVE)
        self.assertContains(self.client.get(reverse("remote_users"), {"group": "Wireless Security"}), "Wi-Fi Guest")
        self.assertContains(self.client.get(reverse("remote_users")), "Generate missing PSKs")
        self.assertTrue(all(not call.kwargs["allow_redirects"] for call in client.request.call_args_list))

    def test_partial_or_foreign_graph_pages_do_not_publish(self):
        users = reply({"value": [{"id": ACTIVE, "displayName": "Guest", "mail": None, "accountEnabled": True}]})
        token = reply({"access_token": "fixture-token"})
        self.sync([token, users, reply({"value": []})])
        good = latest_success(self.source.source)
        groups = reply({"value": [{"id": GROUP, "displayName": "Wi-Fi", "mail": None}]})
        self.sync([token, users, groups, reply({"responses": []})])
        failed = SyncRun.objects.filter(source=self.source.source).latest("pk")
        self.assertEqual(failed.status, SyncRun.Status.FAILED)
        self.assertIn("incomplete membership batch", failed.error)
        self.assertEqual(latest_success(self.source.source), good)

        client = self.sync([token, reply({"value": [], "@odata.nextLink": "https://outside.example.test/v1.0/users"})])
        self.assertEqual(client.request.call_count, 2)
        self.assertEqual(latest_success(self.source.source), good)
        self.assertIn("invalid pagination link", SyncRun.objects.filter(source=self.source.source).latest("pk").error)
