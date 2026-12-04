# A browser can open a connection before sending a request. Keep other
# requests moving while an idle connection waits for its first bytes.
worker_class = "gthread"
threads = 4
keepalive = 2
