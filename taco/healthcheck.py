import http.client
import os
import socket
import ssl


class LoopbackTLSConnection(http.client.HTTPSConnection):
    def connect(self):
        connection = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock = self._context.wrap_socket(connection, server_hostname=self.host)


def main(port=8000):
    if os.environ.get("TACO_TLS_MODE", "direct") == "proxy":
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    else:
        context = ssl.create_default_context()
        context.load_verify_locations(os.environ.get("TACO_TLS_CERT_FILE", "secrets/tls.crt"))
        host = os.environ.get("TACO_TLS_HEALTH_HOST", "localhost")
        client = LoopbackTLSConnection(host, port, timeout=3, context=context)
    try:
        client.request("GET", "/healthz/")
        return 0 if client.getresponse().status == 200 else 1
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
