import sys
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_server


class BOLATests(unittest.TestCase):

    def request(self, mode, user, order_id):
        server = create_server(0, mode)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()

        try:
            port = server.server_address[1]
            req = Request(
                f"http://127.0.0.1:{port}/api/orders/{order_id}",
                headers={"X-Lab-User": user},
            )
            try:
                with urlopen(req, timeout=5) as response:
                    return response.status
            except HTTPError as error:
                try:
                    return error.code
                finally:
                    error.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)

    def test_owner_can_access_own_order(self):
        self.assertEqual(self.request("secure", "alice", "1001"), 200)

    def test_secure_api_blocks_other_users_order(self):
        self.assertEqual(self.request("secure", "alice", "1002"), 403)

    def test_vulnerable_api_exposes_other_users_order(self):
        self.assertEqual(self.request("vulnerable", "alice", "1002"), 200)

    def test_unknown_order_returns_404(self):
        self.assertEqual(self.request("secure", "alice", "9999"), 404)


if __name__ == "__main__":
    unittest.main()
