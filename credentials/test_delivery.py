from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from email import policy as email_policy
from email.parser import BytesParser

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import SmtpSettings
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupRule, RemoteUserGroup
from directory.providers import MockWorkspace
from directory.sync import process_one as sync_one, queue_sync
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement
from infrastructure.ownership import scope

from . import delivery, psk, remote_psk, replacement_email
from .delivery_templates import DEMO_KEY, render_message
from .models import LocalPsk, PskDelivery, PskDeliverySettings, PskEvent, PskRegeneration, PskReplacementEmail, RemotePsk


class KeyDeliveryTests(TestCase):
    key_value = "Dummy-fixture-key-79<&>"

    @classmethod
    def setUpTestData(cls):
        temporary = Path(cls.enterClassContext(TemporaryDirectory()))
        key = temporary / "psk.key"
        key.write_text("ab" * 32, encoding="ascii")
        cls.enterClassContext(override_settings(PSK_KEY_FILE=key))
        cls.admin = get_user_model().objects.create_superuser("delivery-admin")
        cls.staff = get_user_model().objects.create_user("delivery-staff", is_staff=True)
        cls.config = PskDeliverySettings.objects.create(pk=1, enabled=True)
        cls.relay = SmtpSettings.objects.create(
            pk=1, host="smtp.example.test",
            sender="wifi@example.test", recipients=["operator@example.test"],
        )
        cls.source = DirectoryConnection.objects.create(name="Dummy source", prepare_on_sync=True)
        group = RemoteUserGroup.objects.create(connection=cls.source, name="Dummy group")
        RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        queue_sync(None, cls.source.source)
        sync_one(MockWorkspace(), source=cls.source.source)
        cls.key = RemotePsk.objects.get(connection=cls.source, external_id="alex")
        remote_psk.save(cls.source.pk, "alex", cls.admin, cls.key_value, PskEvent.Action.RESET, 1)
        cls.key.refresh_from_db()
        cls.target = FortiGate.objects.create(name="Dummy gate", origin="https://gate.example.test", profile="Campus")
        cls.policy = DeploymentPolicy.objects.create(
            **scope(cls.target), name="Dummy policy", remote_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500, deliver_new_remote_keys=True,
        )
        cls.placement = FortiGateKeyPlacement.objects.create(
            **scope(cls.target), remote_key=cls.key, policy=cls.policy, group="Guest", entry="dummy-alex",
            vlan=217, deployed_revision=cls.key.revision,
        )

    def test_confirmed_replacement_cannot_send_to_a_changed_address(self):
        batch = PskRegeneration.objects.create(kind="remote", created_by=self.admin, plan={})
        intent = PskReplacementEmail.objects.create(
            regeneration=batch, remote_key=self.key, revision=self.key.revision, recipient="alex@example.test",
        )
        replacement_email.confirm([self.placement])
        intent.refresh_from_db()
        self.assertEqual(intent.confirmed_placement_id, self.placement.pk)
        delivery.queue_first_deployments(self.policy, [self.placement])
        self.assertFalse(PskDelivery.objects.exists())
        remote_psk.latest_run(self.source).identities.filter(external_id="alex").update(email="changed@example.test")
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)

    def verify_email(self, recipient="alex@example.test"):
        with patch("smtplib.SMTP") as smtp_client:
            self.assertTrue(delivery.process_one())
            relay = smtp_client.return_value
            relay.starttls.assert_called_once()
            _, addresses, contents = relay.sendmail.call_args.args
        self.assertEqual(addresses, [recipient])
        message = BytesParser(policy=email_policy.default).parsebytes(contents)
        self.assertIn(self.key_value, message.get_body(preferencelist=("plain",)).get_content())
        self.assertIn("Dummy-fixture-key-79&lt;&amp;&gt;", message.get_body(preferencelist=("html",)).get_content())
        self.assertNotIn(self.key_value, str(message["Subject"]))
        self.assertIsNone(message["Bcc"])
        self.assertFalse(delivery.process_one())

    def test_onboarding_sends_directly_once_without_a_base_url(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        delivery.queue_first_deployments(self.policy, [self.placement])
        self.assertEqual(PskDelivery.objects.count(), 1)
        self.verify_email()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.SENT)
        self.assertEqual(self.client.get("/wifi-key/").status_code, 404)

    def test_remote_onboarding_skips_revision_already_delivered_from_another_profile(self):
        other = FortiGate.objects.create(name="Other gate", origin="https://other.example.test", profile="Another profile")
        other_placement = FortiGateKeyPlacement.objects.create(
            **scope(other), remote_key=self.key, group="Guest", entry="dummy-alex", vlan=217,
            deployed_revision=self.key.revision,
        )
        PskDelivery.objects.create(placement=other_placement, revision=self.key.revision,
                                   recipient="alex@example.test", status=PskDelivery.Status.SENT)
        delivery.queue_first_deployments(self.policy, [self.placement])
        self.assertEqual(PskDelivery.objects.count(), 1)

    def test_local_onboarding_queues_once_even_after_a_new_verified_placement(self):
        group = LocalGroup.objects.create(name="Local guests")
        identity = LocalIdentity.objects.create(
            username="guest", display_name="Guest", email="guest@example.test",
            first_key_email_recipient="guest@example.test",
        )
        identity.groups.add(group)
        psk.save(identity.pk, self.admin, self.key_value, PskEvent.Action.MANUAL, 0)
        key = LocalPsk.objects.get(identity=identity)
        other = FortiGate.objects.create(name="Second gate", origin="https://second.example.test", profile="Guest profile")
        placements = []
        for target in [self.target, other]:
            policy = DeploymentPolicy.objects.create(
                **scope(target), name="Local policy", local_group=group, vlan=217,
                group_limit=50, max_profile_groups=10, max_profile_keys=500,
            )
            placements.append(FortiGateKeyPlacement.objects.create(
                **scope(target), policy=policy, local_key=key, group="Guest", entry="local-guest",
                vlan=217, deployed_revision=key.revision,
            ))
        self.assertTrue(delivery.queue_local_provisioning_email(placements[0], identity, self.admin))
        self.assertFalse(delivery.queue_local_provisioning_email(
            placements[1], identity, self.admin, approved_recipient=identity.email,
        ))
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_called_once()
        placements[0].delete()
        self.assertFalse(delivery.queue_local_provisioning_email(
            placements[1], identity, self.admin, approved_recipient=identity.email,
        ))
        job = PskDelivery.objects.get()
        self.assertEqual(job.first_local_key, key)
        self.assertEqual(job.status, PskDelivery.Status.SENT)

    def test_stale_revision_cancels_delivery_before_decryption(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        RemotePsk.objects.filter(pk=self.key.pk).update(revision=3)
        with patch("credentials.remote_psk.decrypt") as decrypt, patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            decrypt.assert_not_called()
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)

    def test_disabling_delivery_cancels_waiting_jobs_and_preserves_sent_history(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        PskDelivery.objects.create(
            placement=self.placement, revision=self.key.revision, recipient="alex@example.test",
            status=PskDelivery.Status.SENT,
        )
        self.client.force_login(self.admin)
        url = reverse("psk_delivery_settings")
        self.assertRedirects(self.client.post(url, {"subject": self.config.subject, "body": self.config.body}), url)
        self.assertCountEqual(PskDelivery.objects.values_list("status", flat=True), ["canceled", "sent"])
        self.assertFalse(delivery.process_one())

    def test_manual_delivery_approval_and_retry_deduplication(self):
        url = reverse("send_remote_psk", args=[self.key.pk])
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.admin)
        choices = self.client.get(url).context["choices"]
        approval = {"approval": choices[0]["approval"]}
        self.assertRedirects(self.client.post(url, approval), reverse("psk_delivery_settings"))
        self.assertRedirects(self.client.post(url, approval), reverse("psk_delivery_settings"))
        self.assertEqual(PskDelivery.objects.count(), 1)
        self.verify_email()
        self.assertNotContains(self.client.get(reverse("psk_delivery_settings")), self.key_value)

    def test_local_manual_delivery_requires_verified_current_placement(self):
        group = LocalGroup.objects.create(name="Dummy local group")
        identity = LocalIdentity.objects.create(username="dummy", display_name="Dummy Local", email="dummy@example.test")
        identity.groups.add(group)
        psk.save(identity.pk, self.admin, self.key_value, PskEvent.Action.MANUAL, 0)
        key = LocalPsk.objects.get(identity=identity)
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local policy", local_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        self.client.force_login(self.admin)
        url = reverse("send_local_psk", args=[key.pk])
        blocked = self.client.get(url)
        self.assertEqual(blocked.context["choices"], [])
        self.assertContains(blocked, "This user has a valid email address")
        self.assertContains(blocked, reverse("fortigate_sync_preview", args=[self.target.pk]))
        LocalIdentity.objects.filter(pk=identity.pk).update(email="")
        self.assertContains(self.client.get(url), "Add a valid email address")
        LocalIdentity.objects.filter(pk=identity.pk).update(email=identity.email)
        FortiGateKeyPlacement.objects.create(
            **scope(self.target), local_key=key, policy=policy, group="Guest", entry="dummy-local",
            vlan=217, deployed_revision=key.revision,
        )
        approval = self.client.get(url).context["choices"][0]["approval"]
        self.assertRedirects(self.client.post(url, {"approval": approval}), reverse("psk_delivery_settings"))
        self.verify_email("dummy@example.test")

    def test_undeployed_local_user_can_opt_in_and_address_changes_clear_the_request(self):
        identity = LocalIdentity.objects.create(username="dummy", display_name="Dummy Local", email="dummy@example.test")
        url = reverse("local_user_edit", args=[identity.pk])
        values = {"username": identity.username, "display_name": identity.display_name, "enabled": "on", "email": identity.email}
        self.client.force_login(self.staff)
        self.assertNotContains(self.client.get(url), "email_first_key")
        self.assertRedirects(self.client.post(url, {**values, "email_first_key": "on"}), reverse("local_users"))
        identity.refresh_from_db()
        self.assertEqual(identity.first_key_email_recipient, "")
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(url), "Email the Wi-Fi key after its first FortiGate deployment")
        self.assertRedirects(self.client.post(url, {**values, "email_first_key": "on"}), reverse("local_users"))
        identity.refresh_from_db()
        self.assertEqual(identity.first_key_email_recipient, identity.email)
        self.client.force_login(self.staff)
        self.assertRedirects(self.client.post(url, {**values, "email": "other@example.test"}), reverse("local_users"))
        identity.refresh_from_db()
        self.assertEqual(identity.first_key_email_recipient, "")

    def test_template_preview_uses_dummy_data_and_test_mail_uses_admin_recipients(self):
        self.client.force_login(self.admin)
        url = reverse("psk_delivery_settings")
        values = {
            "subject": "Custom subject", "body": "Hi ${name}. Key: ${key}",
            "html_body": '<p style="color:#123456">Welcome ${name}. <b>${key}</b></p>', "enabled": "on",
        }
        preview = self.client.post(url, {**values, "action": "preview"})
        self.assertContains(preview, "Example User")
        self.assertContains(preview, DEMO_KEY)
        self.assertNotContains(preview, self.key_value)
        self.assertContains(preview, "sandbox")
        self.assertContains(preview, "color:#123456")
        self.config.refresh_from_db()
        self.assertNotEqual(self.config.subject, values["subject"])
        self.assertContains(self.client.post(url, {**values, "body": "Missing key"}), "Include")
        self.assertRedirects(self.client.post(url, values), url)
        with patch("accounts.smtp.send") as send:
            self.assertRedirects(self.client.post(reverse("psk_delivery_test")), url)
            _, title, body, recipients = send.call_args.args
            self.assertEqual(title, "[Test] Custom subject")
            self.assertIn(DEMO_KEY, body)
            self.assertEqual(recipients, self.relay.recipients)
            self.assertIn(DEMO_KEY, send.call_args.kwargs["html_body"])

    def test_html_templates_keep_keys_out_of_attributes_and_escape_recipient_text(self):
        self.client.force_login(self.admin)
        url = reverse("psk_delivery_settings")
        values = {"subject": "Welcome", "body": "Key: ${key}", "enabled": "on"}
        unsafe = '<img src="https://example.test/${key}"><p>${key}</p>'
        self.assertContains(self.client.post(url, {**values, "html_body": unsafe}), "visible HTML text")
        self.assertContains(
            self.client.post(url, {**values, "html_body": "<script>alert(1)</script><b>${key}</b>"}),
            "without scripts",
        )
        safe = "<p>${name}</p><strong>${key}</strong>"
        self.assertRedirects(self.client.post(url, {**values, "html_body": safe}), url)
        self.config.refresh_from_db()
        self.assertIn("&lt;Alex&gt;", render_message(self.config, "<Alex>", self.key_value).html)
        self.assertRedirects(self.client.post(url, {**values, "html_body": ""}), url)
        self.config.refresh_from_db()
        self.assertEqual(render_message(self.config, "<Alex>", self.key_value).html, "")

    def test_a_decryption_error_fails_without_contacting_smtp(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        with patch("credentials.remote_psk.decrypt", side_effect=psk.PskError), patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.FAILED)

    def test_disabled_policy_cancels_queued_automatic_delivery(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        DeploymentPolicy.objects.filter(pk=self.policy.pk).update(deliver_new_remote_keys=False)
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)

    def second_remote_placement(self, revision):
        target = FortiGate.objects.create(name="Second gate", origin="https://second.example.test", profile="Annex")
        policy = DeploymentPolicy.objects.create(
            **scope(target), name="Annex policy", remote_group=self.policy.remote_group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500, deliver_new_remote_keys=True,
        )
        return FortiGateKeyPlacement.objects.create(
            **scope(target), policy=policy, remote_key=self.key, group="Guest", entry="dummy-alex",
            vlan=217, deployed_revision=revision,
        )

    def test_bulk_group_preview_waits_for_all_profiles_and_queues_once(self):
        self.client.force_login(self.admin)
        group = self.policy.remote_group
        second = self.second_remote_placement(1)
        url = reverse("psk_bulk_delivery_preview", args=["groups"])
        selection = {"selected_ids": f"remote:{group.pk}"}
        response = self.client.post(url, selection)
        self.assertContains(response, "Waiting for replacement deployment")
        self.assertContains(response, "No confirmed deployment")
        self.assertNotContains(response, self.key_value)
        second.deployed_revision = self.key.revision
        second.save()
        response = self.client.post(url, selection)
        self.assertContains(response, "Approve and queue 1 email")
        self.assertFalse(PskDelivery.objects.exists())
        approval = {"approval": response.context["approval"], "action": "approve"}
        self.assertRedirects(self.client.post(url, approval), reverse("psk_delivery_settings"))
        self.assertContains(self.client.post(url, approval), "Email already queued or requested")
        delivery.queue_first_deployments(second.policy, [second])
        self.assertEqual(PskDelivery.objects.count(), 1)
        self.verify_email()
        second.delete()
        self.placement.delete()
        self.assertContains(self.client.post(url, selection), "Already delivered")

    def test_bulk_local_preview_binds_address_and_worker_revalidates(self):
        group = LocalGroup.objects.create(name="Dummy local guests")
        user = LocalIdentity.objects.create(username="guest", display_name="Guest", email="guest@example.test")
        user.groups.add(group)
        LocalIdentity.objects.create(username="other", display_name="Other").groups.add(group)
        psk.save(user.pk, self.admin, self.key_value, PskEvent.Action.MANUAL, 0)
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local policy", local_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        FortiGateKeyPlacement.objects.create(
            **scope(self.target), local_key=user.psk, policy=policy, group="Guest", entry="local-guest",
            vlan=217, deployed_revision=1,
        )
        url = reverse("psk_bulk_delivery_preview", args=["local"])
        self.client.force_login(self.staff)
        self.assertEqual(self.client.post(url, {"users": [user.pk]}).status_code, 403)
        self.client.force_login(self.admin)
        page = self.client.post(url, {"users": [user.pk]})
        user.email = "changed@example.test"
        user.save()
        updated = self.client.post(url, {"approval": page.context["approval"], "action": "approve"})
        self.assertContains(updated, "Review this updated preview")
        self.assertFalse(PskDelivery.objects.exists())
        self.assertRedirects(self.client.post(url, {
            "approval": updated.context["approval"], "action": "approve",
        }), reverse("psk_delivery_settings"))
        user.groups.clear()
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)

    def test_remote_single_editor_waits_for_all_tracked_profiles(self):
        second = self.second_remote_placement(self.key.revision)
        identity = remote_psk.latest_run(self.source).identities.get(external_id="alex")
        self.client.force_login(self.admin)
        url = reverse("edit_remote_psk", args=[identity.pk])
        self.assertContains(self.client.get(url), "Email this key after deployment")
        self.assertRedirects(self.client.post(url, {
            "action": "manual", "manual-key": self.key_value, "manual-revision": self.key.revision,
            "manual-confirm_replace": "on", "manual-email_after_deployment": "on",
        }), url)
        intent = PskReplacementEmail.objects.get(remote_key=self.key)
        self.assertEqual(intent.requested_by, self.admin)
        self.assertIsNone(intent.regeneration_id)
        self.assertEqual(intent.required_placements, [self.placement.pk, second.pk])
        self.placement.deployed_revision = intent.revision
        self.placement.save()
        replacement_email.confirm([self.placement])
        self.assertFalse(delivery.process_one())
        second.deployed_revision = intent.revision
        second.save()
        replacement_email.confirm([second])
        self.verify_email()

    def test_local_single_editor_emails_first_key_after_verified_deployment(self):
        group = LocalGroup.objects.create(name="Local policy group")
        identity = LocalIdentity.objects.create(username="new-guest", display_name="Guest", email="guest@example.test")
        identity.groups.add(group)
        self.client.force_login(self.admin)
        url = reverse("local_user_edit", args=[identity.pk])
        self.assertContains(self.client.get(url), "Email this key after deployment")
        self.assertRedirects(self.client.post(url, {
            "action": "manual", "manual-key": self.key_value, "manual-revision": 0,
            "manual-email_after_deployment": "on",
        }), f"{url}#wifi-psk")
        self.assertFalse(delivery.process_one())
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local policy", local_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        placement = FortiGateKeyPlacement.objects.create(
            **scope(self.target), local_key=identity.psk, policy=policy, group="Guest", entry="local-guest",
            vlan=217, deployed_revision=1,
        )
        replacement_email.confirm([placement])
        self.assertFalse(delivery.queue_local_provisioning_email(
            placement, identity, self.admin, approved_recipient=identity.email,
        ))
        self.verify_email(identity.email)

    def test_bulk_preview_skips_failed_mail_until_an_explicit_resend(self):
        identity = remote_psk.latest_run(self.source).identities.get(external_id="alex")
        PskDelivery.objects.create(
            placement=self.placement, recipient=identity.email, revision=self.key.revision,
            status=PskDelivery.Status.FAILED,
        )
        self.client.force_login(self.admin)
        response = self.client.post(reverse("psk_bulk_delivery_preview", args=["remote"]), {
            "records": [identity.pk],
        })
        self.assertContains(response, "Previous delivery failed")
        self.assertNotContains(response, "Approve and queue")
