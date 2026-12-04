import json
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from .connections import ManagedDirectory
from .models import DirectoryConnection, SyncRun
from .providers import MockWorkspace
from .sync import claim_sync, finish_sync, latest_success, process_one


class DirectoryConnectionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.admin = users.create_user("admin", is_staff=True, is_superuser=True)
        cls.operator = users.create_user("operator", is_staff=True)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        cls.key_data = json.dumps({
            "type": "service_account",
            "client_email": "service-account@example.test",
            "token_uri": "https://oauth2.googleapis.com/token",
            "private_key": pem,
        }).encode()

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        key_file = Path(temporary.name, "directory_key")
        key_file.write_text(token_hex(32), encoding="ascii")
        self.enterContext(self.settings(DIRECTORY_KEY_FILE=key_file))
        self.client.force_login(self.admin)

    def create_connection(self, name, customer):
        response = self.client.post(reverse("directory_connection_new"), {
            "name": name, "customer_id": customer, "subject": "delegate@example.test",
            "enabled": "on", "service_account_key": SimpleUploadedFile("service.json", self.key_data),
        })
        connection = DirectoryConnection.objects.get(name=name)
        self.assertRedirects(response, f"/?source={connection.source}")
        self.assertNotIn(b"PRIVATE KEY", bytes(connection.encrypted_key))
        self.assertNotContains(self.client.get(reverse("directory_connection_edit", args=[connection.pk])),
                               "BEGIN PRIVATE KEY")
        return connection

    def test_connections_sync_and_preview_independently(self):
        staff = self.create_connection("Staff", "Cstaff")
        students = self.create_connection("Students", "Cstudents")
        page = self.client.get(f"/?source={staff.source}")
        self.assertContains(page, "Staff")
        self.assertContains(page, "Students")

        self.assertRedirects(self.client.post(f"/sync/?source={staff.source}"), f"/?source={staff.source}")
        with patch("directory.connections.WorkspaceDirectory", autospec=True) as adapter:
            adapter.return_value.fetch_snapshot.return_value = MockWorkspace().fetch_snapshot()
            self.assertTrue(process_one(ManagedDirectory(staff.pk), source=staff.source))
            adapter.assert_called_once_with("Cstaff", "delegate@example.test", key_data=self.key_data)

        snapshot = latest_success(staff.source)
        self.assertIsNone(latest_success(students.source))
        self.assertContains(self.client.get(f"/?source={staff.source}"), "Last successful sync")
        self.assertContains(self.client.get(f"/?source={students.source}"), "Waiting for a directory snapshot")
        response = self.client.post(f"/policy/?source={staff.source}", {
            "revision": snapshot.pk, "group": "wifi", "match_mode": "all",
        })
        self.assertContains(response, "2 of 5 eligible")
        self.assertContains(self.client.get(f"/policy/?source={students.source}"), "Sync the directory first")

    def test_disable_cancels_work_and_preserves_connection_identity(self):
        connection = self.create_connection("Staff", "Cstaff")
        self.client.post(f"/sync/?source={connection.source}")
        claim = claim_sync(connection.source)
        response = self.client.post(reverse("directory_connection_edit", args=[connection.pk]), {
            "name": "Former staff", "customer_id": "Cother", "subject": "delegate@example.test",
        })
        self.assertRedirects(response, f"/?source={connection.source}")
        connection.refresh_from_db()
        self.assertEqual(connection.customer_id, "Cstaff")
        self.assertEqual(connection.name, "Former staff")
        self.assertFalse(connection.enabled)
        finish_sync(claim, snapshot=MockWorkspace().fetch_snapshot())
        self.assertIsNone(latest_success(connection.source))
        self.client.post(f"/sync/?source={connection.source}")
        self.assertEqual(SyncRun.objects.get(source=connection.source).status, SyncRun.Status.FAILED)

    def test_only_admins_manage_connections_and_invalid_keys_are_rejected(self):
        url = reverse("directory_connection_new")
        data = {
            "name": "Staff", "customer_id": "Cstaff", "subject": "delegate@example.test",
            "service_account_key": SimpleUploadedFile("service.json", b'{"type":"other"}'),
        }
        self.assertContains(self.client.post(url, data), "valid Google Cloud service account JSON")
        self.assertFalse(DirectoryConnection.objects.exists())
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, {}).status_code, 403)

    def test_source_type_selection_and_remote_user_list(self):
        overview = self.client.get(reverse("directory"))
        self.assertContains(overview, "No remote sources configured.")
        picker = reverse("directory_connection_add")
        self.assertContains(self.client.get(picker), "Remote identity source type")
        self.assertRedirects(self.client.get(picker, {"provider": "google"}), reverse("directory_connection_new"))
        self.assertContains(self.client.get(picker, {"provider": "unknown"}), "Select a valid choice")

        staff = self.create_connection("Staff", "Cstaff")
        students = self.create_connection("Students", "Cstudents")
        for source in (staff.source, staff.source, students.source, "mock"):
            selection = "builtin" if source == "mock" else source
            self.client.post(f"/sync/?source={selection}")
            self.assertTrue(process_one(MockWorkspace(), source=source))

        remote_users = reverse("remote_users")
        response = self.client.get(remote_users)
        self.assertContains(response, "alex@example.test", count=2)
        self.assertEqual(response.context["page"].paginator.count, 10)
        response = self.client.get(remote_users, {"source": staff.source, "q": "alex"})
        self.assertContains(response, "alex@example.test", count=1)
        self.assertContains(response, "wifi-eligible@example.test")
        self.assertEqual([name for _, name in response.context["rows"]], ["Staff"])
        response = self.client.get(remote_users, {"source": "builtin"})
        self.assertEqual({name for _, name in response.context["rows"]}, {"Mock directory"})
        self.assertEqual(response.context["page"].paginator.count, 5)
