import json
from datetime import timedelta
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
from django.utils import timezone

from .connections import ManagedDirectory
from .models import DirectoryConnection, SyncRun
from .providers import MockWorkspace
from .sync import claim_sync, finish_sync, latest_success, process_one, queue_sync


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

        self.assertIsNotNone(latest_success(staff.source))
        self.assertIsNone(latest_success(students.source))
        self.assertContains(self.client.get(f"/?source={staff.source}"), "Last successful sync")
        self.assertContains(self.client.get(f"/?source={students.source}"), "Waiting for a directory snapshot")
        self.assertEqual(
            self.client.get(reverse("remote_users"), {"source": staff.source}).context["page"].paginator.count, 5,
        )
        self.assertEqual(
            self.client.get(reverse("remote_users"), {"source": students.source}).context["page"].paginator.count, 0,
        )

    def test_source_list_shows_last_success_even_after_a_failed_run(self):
        now = timezone.now().replace(microsecond=0)
        staff = DirectoryConnection.objects.create(name="Staff", next_sync_at=now + timedelta(hours=1))
        students = DirectoryConnection.objects.create(name="Students")
        successful_at = now - timedelta(hours=1)
        SyncRun.objects.create(source=staff.source, status=SyncRun.Status.SUCCEEDED, finished_at=successful_at)
        SyncRun.objects.create(source=staff.source, status=SyncRun.Status.FAILED, finished_at=now)
        response = self.client.get(reverse("directory"))
        self.assertEqual(response.context["source_rows"], [(staff, successful_at), (students, None)])
        self.assertContains(response, f'datetime="{staff.next_sync_at.isoformat()}"')
        self.assertNotContains(response, f'datetime="{now.isoformat()}"')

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

    def test_source_and_remote_user_column_filters(self):
        staff = self.create_connection("Staff", "Cstaff")
        students = self.create_connection("Students", "Cstudents")
        students.enabled = False
        students.save(update_fields=["enabled"])
        response = self.client.get(reverse("directory"), {
            "source": staff.source, "status": "disabled", "search": "Google",
        })
        self.assertEqual(response.context["connections"], [students])
        self.assertEqual(response.context["connection"], staff)
        self.assertContains(response, 'aria-label="Filter by status (active)"')
        self.assertContains(response, f'name="source" value="{staff.source}"')

        self.client.post(f"/sync/?source={staff.source}")
        self.assertTrue(process_one(MockWorkspace(), source=staff.source))
        response = self.client.get(reverse("remote_users"), {
            "source": staff.source, "group": "wifi-eligible", "status": "active", "ou": "Employees",
        })
        self.assertEqual(
            [identity.email for identity, _ in response.context["rows"]], ["alex@example.test"],
        )

    def test_remote_keys_cover_active_users_without_a_deployment_policy(self):
        from secrets import token_hex

        from credentials.models import RemotePsk, RemotePskReveal

        staff = self.create_connection("Staff", "Cstaff")
        students = self.create_connection("Students", "Cstudents")
        edit = reverse("directory_connection_edit", args=[staff.pk])
        self.assertContains(self.client.get(edit), "Wi-Fi PSK generation")
        data = {
            "name": staff.name, "subject": staff.subject, "enabled": "on",
            "psk-generation_style": "words", "psk-word_count": 4, "psk-separator": "dot",
        }
        self.assertContains(self.client.post(edit, {**data, "psk-word_count": 9}), "less than or equal to 8")
        self.assertRedirects(self.client.post(edit, data), f"/?source={staff.source}")
        staff.refresh_from_db()
        self.assertEqual(staff.psk_generation_settings["generation_style"], "words")
        with TemporaryDirectory() as temporary:
            key_path = Path(temporary, "psk")
            key_path.write_text(token_hex(32))
            with self.settings(PSK_KEY_FILE=key_path):
                for source in (staff, students):
                    self.client.post(f"/sync/?source={source.source}")
                    self.assertTrue(process_one(MockWorkspace(), source=source.source))

                url = reverse("generate_remote_keys")
                self.assertContains(self.client.get(reverse("remote_users")), "Generate missing PSKs")
                self.assertRedirects(self.client.post(url), reverse("remote_users"))
                expected = latest_success(staff.source).identities.filter(suspended=False).count()
                self.assertEqual(RemotePsk.objects.count(), expected * 2)
                staff_key = RemotePsk.objects.get(connection=staff, external_id="alex")
                student_key = RemotePsk.objects.get(connection=students, external_id="alex")
                self.assertNotEqual(staff_key.ciphertext, student_key.ciphertext)
                ciphertext = staff_key.ciphertext

                self.client.post(f"/sync/?source={staff.source}")
                self.assertTrue(process_one(MockWorkspace(), source=staff.source))
                self.client.post(url)
                staff_key.refresh_from_db()
                self.assertEqual(staff_key.ciphertext, ciphertext)
                self.assertEqual(RemotePsk.objects.count(), expected * 2)

                reveal = reverse("reveal_remote_psk", args=[staff_key.pk])
                self.assertContains(self.client.get(reverse("remote_users")), reveal)
                response = self.client.post(reveal)
                from credentials.psk import COMMON_WORDS

                words = response.json()["key"].split(".")
                self.assertEqual(len(words), 4)
                self.assertTrue(set(words) <= set(COMMON_WORDS))
                student_reveal = reverse("reveal_remote_psk", args=[student_key.pk])
                self.assertRegex(self.client.post(student_reveal).json()["key"], r"^[A-Za-z0-9]{32}$")
                self.assertIn("no-store", response.headers["Cache-Control"])
                self.assertEqual(RemotePskReveal.objects.get(credential=staff_key).operator, self.admin)
                self.client.force_login(self.operator)
                self.assertEqual(self.client.post(url).status_code, 403)
                self.assertEqual(self.client.post(reveal).status_code, 403)
                self.client.force_login(self.admin)
                run, _ = queue_sync(self.admin, staff.source)
                SyncRun.objects.filter(pk=run.pk).update(status=SyncRun.Status.FAILED)
                page = self.client.get(reverse("remote_users"))
                self.assertContains(page, reveal)
                self.assertContains(page, "Saved keys are available")
                failed_sync_reveal = self.client.post(reveal)
                self.assertEqual(failed_sync_reveal.json()["key"], ".".join(words))
                self.assertIn("no-store", failed_sync_reveal.headers["Cache-Control"])
                self.assertEqual(RemotePskReveal.objects.filter(credential=staff_key, operator=self.admin).count(), 2)
                self.client.force_login(self.operator)
                self.assertEqual(self.client.post(reveal).status_code, 403)
                self.client.force_login(self.admin)

                identity = latest_success(staff.source).identities.get(external_id="alex")
                self.assertEqual(self.client.get(reverse("edit_remote_psk", args=[identity.pk])).status_code, 404)
                self.assertEqual(self.client.get(reverse("reset_remote_psk", args=[identity.pk])).status_code, 404)
                DirectoryConnection.objects.filter(pk=staff.pk).update(enabled=False)
                self.assertNotContains(self.client.get(reverse("remote_users")), reveal)
                self.assertEqual(self.client.post(reveal).status_code, 409)

                DirectoryConnection.objects.filter(pk=staff.pk).update(enabled=True)
                identity.suspended = True
                identity.save(update_fields=["suspended"])
                self.assertNotContains(self.client.get(reverse("remote_users")), reveal)
                self.assertEqual(self.client.post(reveal).status_code, 409)

    def test_edit_remote_psk_reuses_generation_options_and_protects_replacements(self):
        from credentials.models import RemotePsk, RemotePskChange

        staff = self.create_connection("Staff", "Cstaff")
        staff.psk_generation_settings = {"minimum": 12, "maximum": 12}
        staff.save(update_fields=["psk_generation_settings"])
        self.client.post(f"/sync/?source={staff.source}")
        self.assertTrue(process_one(MockWorkspace(), source=staff.source))
        identity = latest_success(staff.source).identities.get(external_id="alex")
        url = reverse("edit_remote_psk", args=[identity.pk])
        with TemporaryDirectory() as temporary:
            key_path = Path(temporary, "psk")
            key_path.write_text(token_hex(32))
            with self.settings(PSK_KEY_FILE=key_path):
                self.assertContains(self.client.get(reverse("remote_users")), url)
                self.assertEqual(self.client.get(url).context["generate_form"]["minimum"].value(), 12)
                manual = {"action": "manual", "manual-revision": 0, "manual-key": "manual-test-key"}
                self.assertRedirects(self.client.post(url, manual), url)
                key = RemotePsk.objects.get(connection=staff, external_id=identity.external_id)
                ciphertext = key.ciphertext
                self.assertContains(self.client.get(url), "Inherit deployment policy")
                override = {"action": "constraints", "constraints-revision": 0, "constraints-client_limit_mode": "specified"}
                self.assertContains(self.client.post(url, override), "Enter the maximum number of clients")
                self.assertRedirects(self.client.post(url, {**override, "constraints-max_key_clients": 2}), url)
                key.refresh_from_db()
                self.assertEqual((key.client_limit_mode, key.max_key_clients, key.revision), ("specified", 2, 1))
                self.assertEqual(key.ciphertext, ciphertext)

                generated = {
                    "action": "generate", "generate-revision": 1,
                    "generate-minimum": 12, "generate-maximum": 12,
                    "generate-character_sets": ["lower", "digits"],
                }
                response = self.client.post(url, generated)
                self.assertTrue(response.context["generate_form"]["confirm_replace"].errors)
                generated["generate-confirm_replace"] = "on"
                self.assertRedirects(self.client.post(url, generated), url)
                self.assertContains(self.client.post(url, generated), "current PSK has changed")
                key.refresh_from_db()
                self.assertEqual(key.revision, 2)
                self.assertEqual(
                    list(RemotePskChange.objects.order_by("pk").values_list("action", flat=True)),
                    ["manual", "constraint", "generated"],
                )
                reveal = reverse("reveal_remote_psk", args=[key.pk])
                self.assertRegex(self.client.post(reveal).json()["key"], r"^[a-z0-9]{12}$")
                self.assertNotContains(self.client.get(url), "manual-test-key")
                self.client.force_login(self.operator)
                self.assertEqual(self.client.get(url).status_code, 403)
                self.assertEqual(self.client.post(url, manual).status_code, 403)
