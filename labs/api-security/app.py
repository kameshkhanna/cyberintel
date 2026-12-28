import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

# Synthetic data only.
ORDERS = {
    "1001": {"id": "1001", "owner": "alice", "item": "Laptop"},
    "1002": {"id": "1002", "owner": "bob", "item": "Monitor"},
}

USERS = {"alice", "bob"}


class APIHandler(BaseHTTPRequestHandler):
    mode = "secure"

    def respond(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/health":
            return self.respond(200, {"status": "ok", "mode": self.mode})

        # Synthetic identity selector for testing, not real authentication.
        user = self.headers.get("X-Lab-User")
        if user not in USERS:
            return self.respond(401, {"error": "Lab identity required"})

        parts = path.strip("/").split("/")
        if len(parts) != 3 or parts[:2] != ["api", "orders"]:
            return self.respond(404, {"error": "Endpoint not found"})

        order = ORDERS.get(parts[2])
        if not order:
            return self.respond(404, {"error": "Order not found"})

        # INTENTIONALLY VULNERABLE in explicit lab mode:
        # ownership verification is skipped.
        if self.mode == "secure" and order["owner"] != user:
            return self.respond(403, {"error": "Access denied"})

        return self.respond(200, order)


def create_server(port=8008, mode="secure"):
    if mode not in {"secure", "vulnerable"}:
        raise ValueError("Invalid lab mode")

    class ConfiguredHandler(APIHandler):
        pass

    ConfiguredHandler.mode = mode
    return ThreadingHTTPServer(("127.0.0.1", port), ConfiguredHandler)


if __name__ == "__main__":
    mode = os.environ.get("LAB_MODE", "secure")
    port = int(os.environ.get("LAB_PORT", "8008"))

    server = create_server(port, mode)
    print(f"CyberIntel API Lab: {mode} mode", flush=True)
    print(f"Listening on http://127.0.0.1:{port}", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
