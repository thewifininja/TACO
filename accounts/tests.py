from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse


class AdministratorSetupTests(TestCase):
    def setUp(self):
        self.local = Client(HTTP_HOST="localhost")
        self.credentials = {
            "username": "first-operator",
            "password1": "Fixture password for setup tests",
            "password2": "Fixture password for setup tests",
        }

    def test_first_operator_can_be_created_once(self):
        users = get_user_model().objects
        self.assertRedirects(self.local.get(reverse("login"), secure=True), reverse("setup"), fetch_redirect_response=False)
        response = self.local.get(reverse("setup"), secure=True)
        self.assertContains(response, "Create an administrator")
        self.assertNotContains(response, "Setup token")

        response = self.local.post(reverse("setup"), self.credentials, secure=True)
        self.assertRedirects(response, reverse("dashboard"))
        operator = users.get()
        self.assertTrue(operator.is_staff and operator.is_superuser)
        self.assertTrue(operator.check_password(self.credentials["password1"]))
        self.assertEqual(int(self.local.session["_auth_user_id"]), operator.pk)
        self.assertTrue(response.cookies["sessionid"]["secure"])
        self.local.post(reverse("logout"))
        response = self.local.post(reverse("login"), {
            "username": self.credentials["username"],
            "password": self.credentials["password1"],
        })
        self.assertRedirects(response, reverse("dashboard"))

        operator.delete()
        self.credentials["username"] = "second-operator"
        self.assertRedirects(self.local.post(reverse("setup"), self.credentials), reverse("login"))
        self.assertFalse(users.exists())

    def test_setup_requires_csrf(self):
        protected = Client(enforce_csrf_checks=True, HTTP_HOST="localhost")
        self.assertEqual(protected.post(reverse("setup"), self.credentials, secure=True).status_code, 403)
        self.assertFalse(get_user_model().objects.exists())

    def test_existing_staff_prevents_browser_bootstrap(self):
        get_user_model().objects.create_user("existing-operator", is_staff=True)
        self.assertRedirects(self.local.get(reverse("setup")), reverse("login"))

    def test_nonlocal_host_or_bind_cannot_create_administrator(self):
        with self.settings(ALLOWED_HOSTS=["taco.example", "localhost"]):
            for address in ("192.0.2.8", "127.0.0.1"):
                client = Client(HTTP_HOST="taco.example", REMOTE_ADDR=address)
                self.assertContains(
                    client.post(reverse("setup"), self.credentials, secure=True),
                    "Local setup required", status_code=403,
                )
            with self.settings(BIND_IP="0.0.0.0"):
                self.assertEqual(self.local.post(reverse("setup"), self.credentials, secure=True).status_code, 403)
            with self.settings(TLS_MODE="proxy"):
                self.assertEqual(self.local.post(reverse("setup"), self.credentials, secure=True).status_code, 403)
        self.assertFalse(get_user_model().objects.exists())

    def test_insecure_setup_rejects_a_forwarded_https_header_in_direct_mode(self):
        insecure = Client(HTTP_HOST="localhost", HTTP_X_FORWARDED_PROTO="https")
        self.assertEqual(insecure.post(reverse("setup"), self.credentials).status_code, 403)
        self.assertFalse(get_user_model().objects.exists())

    def test_http_request_redirects_to_https_with_security_middleware_enabled(self):
        with self.settings(SECURE_SSL_REDIRECT=True):
            result = Client(HTTP_HOST="localhost").get(reverse("login"))
        self.assertRedirects(result, "https://localhost/sign-in/", status_code=301, fetch_redirect_response=False)
