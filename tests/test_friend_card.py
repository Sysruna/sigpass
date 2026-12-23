# SPDX-License-Identifier: Apache-2.0
import json
import threading
import unittest
import urllib.error
import urllib.request

from sigpass.poppy import SigpassService
from sigpass.server import create_server


class TestFriendCardVerify(unittest.TestCase):
    def setUp(self):
        self.svc = SigpassService(dns_resolver=lambda h: ["93.184.216.34"] if h == "agent.example.com" else ["127.0.0.1"])
        self.srv = create_server(self.svc, host="127.0.0.1", port=0)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _post(self, path: str, body: dict):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_verify_urn_qr_https_and_block_ssrf(self):
        st, d = self._post("/v1/friends/verify-card", {"card_url_or_ref": "urn:x-sysruna:agent:shared/coder@1.0.0"})
        self.assertEqual(st, 200)
        self.assertTrue(d["sigpass_card_digest"].startswith("sha256:"))

        st, d = self._post("/v1/friends/verify-card", {"card_url_or_ref": "sysruna://friend?id=agt_leo&name=Leo"})
        self.assertEqual(st, 200)
        self.assertEqual(d["actor_id"], "agt_leo")

        st, d = self._post("/v1/friends/verify-card", {"card_url_or_ref": "https://agent.example.com/.well-known/agent.json"})
        self.assertEqual(st, 200)
        self.assertEqual(d["source_kind"], "https_url")

        st, _ = self._post("/v1/friends/verify-card", {"card_url_or_ref": "https://internal.local/.well-known/agent.json"})
        self.assertIn(st, (400, 403, 422))

        st, _ = self._post("/v1/friends/verify-card", {"card_url_or_ref": "http://agent.example.com/card"})
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main()
