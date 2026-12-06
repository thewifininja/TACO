import os


# A browser can open a connection before sending a request. Keep other
# requests moving while an idle connection waits for its first bytes.
worker_class = "gthread"
threads = 4
keepalive = 2

if os.environ.get("TACO_TLS_MODE", "direct") == "direct":
    certfile = os.environ.get("TACO_TLS_CERT_FILE", "secrets/tls.crt")
    keyfile = os.environ.get("TACO_TLS_KEY_FILE", "secrets/tls.key")
    secure_scheme_headers = {}
