import unittest
from sigpass.delegation import exchange_token_rfc8693, negotiate_poppy_version, validate_cimd_client_id

class DelegationTests(unittest.TestCase):
    def test_poppy_negotiation(self):
        self.assertEqual(negotiate_poppy_version({"poppy_version": "0.4.2"})["negotiated"], "0.4")
        self.assertEqual(negotiate_poppy_version({"poppy_version": "1.0"})["mode"], "native")
        self.assertFalse(negotiate_poppy_version({"poppy_version": "9.9"})["supported"])
    def test_cimd_requires_https_and_public_host(self):
        self.assertFalse(validate_cimd_client_id("http://example.com/client.json")[0])
        self.assertFalse(validate_cimd_client_id("https://127.0.0.1/client.json")[0])
        self.assertTrue(validate_cimd_client_id("https://agent.example.com/.well-known/client.json")[0])
    def test_rfc8693_no_passthrough(self):
        res = exchange_token_rfc8693("orig_tok_abc", "https://api.example.com", "repo:read")
        self.assertFalse(res["passthrough"])
        self.assertNotEqual(res["access_token"], "orig_tok_abc")
