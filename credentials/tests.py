from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from directory.models import LocalIdentity

from . import regeneration
from .models import LocalPsk, PskEvent, PskRegeneration


class LocalPskTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.admin = users.create_user("administrator", is_staff=True, is_superuser=True)
        cls.operator = users.create_user("operator", is_staff=True)
        cls.identity = LocalIdentity.objects.create(username="wifi-user", display_name="Wi-Fi User")

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.key_file = Path(temporary.name, "psk_key")
        self.key_file.write_text(token_hex(32), encoding="ascii")
        self.enterContext(self.settings(PSK_KEY_FILE=self.key_file))
        self.client.force_login(self.admin)
        self.url = reverse("local_psk", args=[self.identity.pk])

    def generate(self, url=None, **options):
        data = {
            "action": "generate",
            "generate-revision": 0,
            "generate-minimum": 16,
            "generate-maximum": 20,
            "generate-character_sets": ["lower", "digits"],
        }
        data.update(options)
        return self.client.post(url or self.url, data)

    def test_bounded_generation_and_audited_reveal(self):
        edit_url = reverse("local_user_edit", args=[self.identity.pk])
        listing = self.client.get(reverse("local_users"))
        self.assertContains(listing, f'href="{edit_url}"', count=1)
        self.assertNotContains(listing, f'href="{self.url}"')
        options = self.client.get(edit_url)
        for label in ("Display name", "Generate PSK", "Save manual PSK", "Minimum length", "Maximum length"):
            self.assertContains(options, label)
        self.assertRedirects(self.generate(edit_url), edit_url + "#wifi-psk")
        self.assertEqual(self.generate(edit_url).status_code, 200)
        self.identity.refresh_from_db()
        self.assertEqual(self.identity.display_name, "Wi-Fi User")
        self.assertEqual(LocalPsk.objects.count(), 1)
        self.assertEqual(PskEvent.objects.count(), 1)

        response = self.client.post(self.url, {"action": "reveal"})
        plaintext = response.context["plaintext"]
        self.assertRegex(plaintext, r"^[a-z0-9]{16,20}$")
        self.assertRegex(plaintext, "[a-z]")
        self.assertRegex(plaintext, "[0-9]")
        self.assertContains(response, plaintext)
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertNotIn(plaintext.encode("ascii"), bytes(LocalPsk.objects.get().ciphertext))
        self.assertNotContains(self.client.get(self.url), plaintext)
        self.assertNotContains(self.client.get(reverse("local_users")), plaintext)
        self.assertEqual(
            list(PskEvent.objects.order_by("pk").values_list("action", "operator_id")),
            [("generated", self.admin.pk), ("revealed", self.admin.pk)],
        )

    def test_reveal_requires_superuser_csrf_and_enabled_identity(self):
        self.generate()
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.url, {"action": "reveal"}).status_code, 403)

        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, {"action": "reveal"}).status_code, 403)
        edit_url = reverse("local_user_edit", args=[self.identity.pk])
        self.assertNotContains(self.client.get(edit_url), "Wi-Fi PSK")
        self.assertEqual(self.client.post(edit_url, {"action": "reveal"}).status_code, 403)
        self.assertNotContains(self.client.get(reverse("local_users")), "Reveal PSK")

        self.client.force_login(self.admin)
        self.identity.enabled = False
        self.identity.save(update_fields=["enabled"])
        self.assertContains(self.client.post(self.url, {"action": "reveal"}), "Enable this local user")
        self.assertEqual(PskEvent.objects.count(), 1)

    def test_missing_or_replaced_encryption_key_fails_safely(self):
        self.key_file.unlink()
        self.assertContains(self.generate(), "key file is missing")
        self.assertFalse(LocalPsk.objects.exists())

        self.key_file.write_text(token_hex(32), encoding="ascii")
        self.generate()
        self.key_file.write_text(token_hex(32), encoding="ascii")
        self.assertContains(self.client.post(self.url, {"action": "reveal"}), "could not be decrypted")

        other = LocalIdentity.objects.create(username="other", display_name="Other")
        url = reverse("local_psk", args=[other.pk])
        self.assertContains(self.generate(url), "Restore the original")
        self.assertEqual(LocalPsk.objects.count(), 1)
        self.assertEqual(PskEvent.objects.count(), 1)

    def test_manual_key_requires_explicit_replacement_and_rejects_stale_updates(self):
        initial = "  custom<Key>& "
        data = {"action": "manual", "manual-revision": 0, "manual-key": initial}
        self.assertRedirects(self.client.post(self.url, data), self.url)
        self.assertNotContains(self.client.get(self.url), "custom")
        self.assertEqual(self.client.post(self.url, {"action": "reveal"}).context["plaintext"], initial)

        data.update({"manual-revision": 1, "manual-key": "ef" * 32})
        self.assertEqual(self.client.post(self.url, data).status_code, 200)
        data["manual-confirm_replace"] = "on"
        self.assertRedirects(self.client.post(self.url, data), self.url)
        self.assertEqual(self.client.post(self.url, {"action": "reveal"}).context["plaintext"], "ef" * 32)
        self.assertContains(self.client.post(self.url, data), "current PSK has changed")
        self.assertEqual(PskEvent.objects.filter(action=PskEvent.Action.MANUAL).count(), 2)

    def test_invalid_manual_and_generator_settings_are_rejected(self):
        invalid = "invalid-credential-é"
        response = self.client.post(self.url, {
            "action": "manual", "manual-revision": 0, "manual-key": invalid,
        })
        self.assertContains(response, "printable ASCII")
        self.assertNotContains(response, invalid)
        response = self.generate(**{"generate-minimum": 24, "generate-maximum": 16})
        self.assertContains(response, "Maximum length must be at least")
        response = self.generate(**{"generate-character_sets": []})
        self.assertContains(response, "This field is required.")
        self.assertFalse(LocalPsk.objects.exists())

    def test_new_user_can_save_and_generate_in_one_submission(self):
        new = reverse("local_user_new")
        self.assertContains(self.client.get(new), "Generate a key")
        data = {
            "username": "new-user", "display_name": "New User", "enabled": "on",
            "psk_mode": "generate", "psk-minimum": 10, "psk-maximum": 12,
            "psk-character_sets": ["upper", "digits"],
        }
        response = self.client.post(new, data)
        identity = LocalIdentity.objects.get(username="new-user")
        key_url = reverse("local_psk", args=[identity.pk])
        self.assertRedirects(response, reverse("local_user_edit", args=[identity.pk]) + "#wifi-psk")
        self.assertIsNone(self.client.get(key_url).context["plaintext"])
        value = self.client.post(key_url, {"action": "reveal"}).context["plaintext"]
        self.assertRegex(value, r"^[A-Z0-9]{10,12}$")
        self.assertRegex(value, "[A-Z]")
        self.assertRegex(value, "[0-9]")
        self.assertEqual(identity.psk.events.filter(action=PskEvent.Action.GENERATED).count(), 1)

    def test_new_user_generation_failures_leave_no_partial_user(self):
        new = reverse("local_user_new")
        data = {
            "username": "new-user", "display_name": "New User", "enabled": "on",
            "psk_mode": "generate", "psk-minimum": 20, "psk-maximum": 10,
            "psk-character_sets": ["lower"],
        }
        self.assertContains(self.client.post(new, data), "Maximum length must be at least")
        self.assertFalse(LocalIdentity.objects.filter(username="new-user").exists())

        data["psk-maximum"] = 20
        self.key_file.unlink()
        self.assertContains(self.client.post(new, data), "encryption key file is missing")
        self.assertFalse(LocalIdentity.objects.filter(username="new-user").exists())
        self.assertFalse(LocalPsk.objects.exists())
        self.assertFalse(PskEvent.objects.exists())

        self.client.force_login(self.operator)
        self.assertNotContains(self.client.get(new), "Generate a key")
        self.assertEqual(self.client.post(new, data).status_code, 403)
        data["psk_mode"] = "none"
        data["psk-minimum"] = ""
        self.assertRedirects(self.client.post(new, data), reverse("local_users"))
        self.assertTrue(LocalIdentity.objects.filter(username="new-user").exists())
        self.assertFalse(LocalPsk.objects.exists())

    def test_add_user_can_set_a_manual_key_without_generator_inputs(self):
        url = reverse("local_user_new")
        response = self.client.get(url)
        self.assertContains(response, "No key yet")
        self.assertContains(response, "Custom key")
        self.assertContains(response, 'value="none" checked')
        data = {
            "username": "manual-user", "display_name": "Manual User", "enabled": "on",
            "psk_mode": "manual", "manual-key": "invalid-é",
            "psk-minimum": "", "psk-maximum": "",
        }
        response = self.client.post(url, data)
        self.assertContains(response, "printable ASCII")
        self.assertNotContains(response, "invalid-é")
        self.assertContains(response, 'value="manual" checked')
        self.assertFalse(LocalIdentity.objects.filter(username="manual-user").exists())

        data["manual-key"] = "  custom<Key>& "
        response = self.client.post(url, data)
        identity = LocalIdentity.objects.get(username="manual-user")
        key_url = reverse("local_psk", args=[identity.pk])
        self.assertRedirects(response, reverse("local_user_edit", args=[identity.pk]) + "#wifi-psk")
        self.assertNotContains(self.client.get(key_url), "custom")
        self.assertEqual(self.client.post(key_url, {"action": "reveal"}).context["plaintext"], data["manual-key"])
        self.assertEqual(identity.psk.events.filter(action=PskEvent.Action.MANUAL).count(), 1)

    def test_inline_reveal_requires_an_explicit_admin_post_and_is_audited(self):
        self.generate()
        listing = self.client.get(reverse("local_users"))
        url = reverse("reveal_local_psk", args=[self.identity.pk])
        edit_url = reverse("local_user_edit", args=[self.identity.pk])
        editor = self.client.get(edit_url)
        self.assertContains(listing, "Reveal PSK")
        self.assertContains(listing, 'value="••••••••"')
        self.assertContains(listing, 'aria-pressed="false"')
        self.assertContains(listing, url)
        self.assertContains(editor, f'data-inline-psk="{url}"')
        self.assertContains(editor, "inline-psk.js")
        self.assertEqual(PskEvent.objects.filter(action=PskEvent.Action.REVEALED).count(), 0)
        self.assertEqual(self.client.get(url).status_code, 405)

        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(url).status_code, 403)
        protected.get(edit_url)
        token = protected.cookies["csrftoken"].value
        response = protected.post(url, {"csrfmiddlewaretoken": token})
        self.assertEqual(response.status_code, 200)
        plaintext = response.json()["key"]
        self.assertNotContains(listing, plaintext)
        self.assertNotContains(editor, plaintext)
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(PskEvent.objects.get(action=PskEvent.Action.REVEALED).operator, self.admin)

        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(url).status_code, 403)
        self.identity.enabled = False
        self.identity.save(update_fields=["enabled"])
        self.client.force_login(self.admin)
        self.assertNotContains(self.client.get(edit_url), "data-inline-psk")
        self.assertEqual(self.client.post(url).status_code, 409)
        self.assertEqual(PskEvent.objects.filter(action=PskEvent.Action.REVEALED).count(), 1)

    def test_common_words_use_reviewed_vocabulary_and_selected_separator(self):
        from .psk import COMMON_WORDS

        self.assertGreaterEqual(len(COMMON_WORDS), 1024)
        self.assertEqual(len(COMMON_WORDS), len(set(COMMON_WORDS)))
        self.assertTrue(all(3 <= len(word) <= 7 and word.isascii() and word.isalpha() for word in COMMON_WORDS))
        response = self.generate(**{
            "generate-generation_style": "words",
            "generate-word_count": 8,
            "generate-separator": "underscore",
            "generate-minimum": "stale-character-value",
        })
        self.assertRedirects(response, self.url)
        value = self.client.post(self.url, {"action": "reveal"}).context["plaintext"]
        words = value.split("_")
        self.assertEqual(len(words), 8)
        self.assertLessEqual(len(value), 63)
        self.assertTrue(set(words) <= set(COMMON_WORDS))

    def test_common_words_work_during_local_user_creation(self):
        url = reverse("local_user_new")
        data = {
            "username": "word-user", "display_name": "Word User", "enabled": "on",
            "psk_mode": "generate", "psk-generation_style": "words", "psk-word_count": 9,
            "psk-separator": "space",
        }
        self.assertContains(self.client.post(url, data), "less than or equal to 8")
        self.assertFalse(LocalIdentity.objects.filter(username="word-user").exists())

        data["psk-word_count"] = 2
        self.assertContains(self.client.post(url, data), "greater than or equal to 3")
        self.assertFalse(LocalIdentity.objects.filter(username="word-user").exists())

        data["psk-word_count"] = 3
        response = self.client.post(url, data)
        identity = LocalIdentity.objects.get(username="word-user")
        key_url = reverse("local_psk", args=[identity.pk])
        self.assertRedirects(response, reverse("local_user_edit", args=[identity.pk]) + "#wifi-psk")
        value = self.client.post(key_url, {"action": "reveal"}).context["plaintext"]
        self.assertRegex(value, r"^[a-z]+(?: [a-z]+){2}$")

    def test_bulk_generation_filters_skips_and_rejects_stale_replacement(self):
        self.generate()
        other = LocalIdentity.objects.create(username="other", display_name="Other")
        disabled = LocalIdentity.objects.create(username="disabled", display_name="Disabled", enabled=False)
        listing = self.client.get(reverse("local_users"), {"psk": "available"})
        self.assertEqual(listing.context["identities"], [self.identity])
        bulk = reverse("local_user_bulk_edit")
        users = [self.identity.pk, other.pk, disabled.pk]
        review = self.client.post(bulk, {"action": "review", "users": users})
        data = {
            "action": "generate", "selection": review.context["selection"],
            "bulk-psk-minimum": 24, "bulk-psk-maximum": 24, "bulk-psk-character_sets": ["lower", "digits"],
        }
        self.assertRedirects(self.client.post(bulk, data), reverse("local_users"))
        self.assertEqual(LocalPsk.objects.get(identity=self.identity).revision, 1)
        self.assertEqual(LocalPsk.objects.get(identity=other).revision, 1)
        self.assertFalse(LocalPsk.objects.filter(identity=disabled).exists())
        preview_url = reverse("preview_local_regeneration")
        stale = self.client.post(preview_url, data, follow=True)
        self.assertContains(stale, "A selected user or key changed.")
        self.assertEqual(PskEvent.objects.count(), 2)

        review = self.client.post(bulk, {"action": "review", "users": users})
        data["selection"] = review.context["selection"]
        legacy = self.client.post(bulk, {**data, "replace": "on"}, follow=True)
        self.assertContains(legacy, "Use Preview key regeneration")
        self.assertCountEqual(LocalPsk.objects.values_list("revision", flat=True), [1, 1])
        response = self.client.post(preview_url, data)
        job = PskRegeneration.objects.get()
        job_url = reverse("psk_regeneration_job", args=[job.pk])
        self.assertRedirects(response, job_url)
        self.assertRedirects(self.client.post(job_url, {"action": "run", "confirm": "on"}), job_url)
        self.assertTrue(regeneration.process_one())
        self.assertCountEqual(LocalPsk.objects.values_list("revision", flat=True), [2, 2])
        self.assertEqual(PskEvent.objects.count(), 4)

    def test_per_key_constraints_are_audited_and_do_not_replace_the_passphrase(self):
        self.generate()
        key = LocalPsk.objects.get(identity=self.identity)
        original_ciphertext = bytes(key.ciphertext)
        edit_url = reverse("local_user_edit", args=[self.identity.pk])
        self.assertContains(self.client.get(edit_url), "Inherit deployment policy")
        data = {
            "action": "constraints", "constraints-revision": 0,
            "constraints-client_limit_mode": "specified",
        }
        self.assertContains(self.client.post(edit_url, data), "Enter the maximum number of clients")
        data["constraints-max_key_clients"] = 2
        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(edit_url, data).status_code, 403)
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(edit_url, data), edit_url + "#wifi-psk")
        key.refresh_from_db()
        self.assertEqual((key.client_limit_mode, key.max_key_clients), ("specified", 2))
        self.assertEqual(key.constraints_revision, 1)
        self.assertEqual(
            PskEvent.objects.get(action=PskEvent.Action.CONSTRAINT).operator_id, self.admin.pk,
        )
        self.assertContains(self.client.post(edit_url, data), "key constraints have changed")
        data.update({"constraints-revision": 1, "constraints-client_limit_mode": "inherit"})
        self.assertRedirects(self.client.post(edit_url, data), edit_url + "#wifi-psk")
        key.refresh_from_db()
        self.assertEqual((key.client_limit_mode, key.max_key_clients), (None, None))
        self.assertEqual(key.revision, 1)
        self.assertEqual(bytes(key.ciphertext), original_ciphertext)
