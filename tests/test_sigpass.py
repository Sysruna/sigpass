import json
from pathlib import Path
import threading
import unittest
import urllib.request

from sigpass.crypto_jws import Ed25519JwsSigner, ed25519_public_from_seed, ed25519_sign, ed25519_verify
from sigpass.errors import SigpassError
from sigpass.poppy import SigpassService
from sigpass.server import create_server


class SigpassTestSuite(unittest.TestCase):
    def test_rfc8032_ed25519_test_vector_1_and_jws_roundtrip(self) -> None:
        # Official RFC 8032 Section 7.1 TEST 1 (empty message)
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pk = ed25519_public_from_seed(sk)
        self.assertEqual(pk, expected_pk)
        sig = ed25519_sign(sk, b"")
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify(pk, b"", sig))
        self.assertFalse(ed25519_verify(pk, b"tampered", sig))

        signer = Ed25519JwsSigner(seed=sk)
        tok = signer.sign_jwt({"sub": "pp_123", "aud": "https://merchant.example"})
        claims = signer.verify_jwt(tok, expected_typ="poppy-session+jwt")
        self.assertEqual(claims["sub"], "pp_123")

    def test_ssrf_guard_v04_v10_negotiation_pairwise_unlinkability_and_rfc8707(self) -> None:
        svc = SigpassService(
            owner_secret=b"0123456789abcdef0123456789abcdef",
            dns_resolver=lambda host: ["169.254.169.254"] if "meta" in host else ["93.184.216.34"],
            fetcher=lambda url: {"poppy_version": "0.4", "name": "Legacy Shop", "capabilities": [{"id": "book"}]},
        )
        # Cloud metadata IP SSRF -> 403 fail-closed
        with self.assertRaises(SigpassError) as ssrf_exc:
            svc.discover_remote("https://meta.evil.example")
        self.assertEqual(ssrf_exc.exception.status, 403)
        self.assertFalse(ssrf_exc.exception.retryable)

        # v0.4 -> 0.4-compat negotiation
        disc = svc.discover_remote("https://shop-a.example")
        self.assertEqual(disc["negotiatedVersion"], "0.4-compat")

        # Pairwise sub unlinkability across two different origins
        s_a = svc.mint_poppy_session(
            target_origin="https://shop-a.example",
            scopes=["booking:write"],
            resource_uri="https://shop-a.example",
            code_verifier="a" * 48,
        )
        s_b = svc.mint_poppy_session(
            target_origin="https://shop-b.example",
            scopes=["booking:write"],
            resource_uri="https://shop-b.example",
        )
        self.assertNotEqual(s_a["pairwiseSub"], s_b["pairwiseSub"])
        self.assertEqual(s_a["pkceChallengeMethod"], "S256")
        self.assertEqual(s_a["receipt"]["receipt_version"], "0.2.2")

        # RFC 8707 cross-origin audience mismatch -> 403
        with self.assertRaises(SigpassError) as aud_exc:
            svc.mint_poppy_session(
                target_origin="https://shop-a.example",
                scopes=["booking:write"],
                resource_uri="https://attacker.example",
            )
        self.assertEqual(aud_exc.exception.status, 403)

        schema_path = Path(__file__).resolve().parent.parent / "schemas" / "contracts" / "receipt.schema.json"
        if schema_path.exists():
            try:
                import jsonschema
                jsonschema.validate(s_a["receipt"], json.loads(schema_path.read_text(encoding="utf-8")))
            except ImportError:
                pass

    def test_http_a2a_agent_card_poppy_and_mcp_2026_07_28(self) -> None:
        svc = SigpassService()
        srv = create_server(svc, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/.well-known/agent-card.json", timeout=5) as resp:
                card = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(card["a2a_version"], "1.0.1")
                verified = svc.signer.verify_jwt(card["signature"]["jws"], expected_typ="a2a-agent-card+jwt")
                self.assertEqual(verified["name"], "sysruna-sigpass")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/.well-known/poppy.json", timeout=5) as resp:
                pman = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(pman["poppy_version"], "1.0")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()


class SigpassCardVerifierTest(unittest.TestCase):
    def test_verify_remote_agent_card_accepts_valid_and_rejects_tampered(self) -> None:
        svc = SigpassService()
        card = svc.signed_agent_card("https://www.sysruna.com")
        ver = svc.verify_remote_agent_card(card, public_jwk=svc.signer.public_jwk())
        self.assertTrue(ver["verified"])
        tampered = dict(card)
        tampered["name"] = "evil-impostor"
        with self.assertRaises(SigpassError) as ctx:
            svc.verify_remote_agent_card(tampered, public_jwk=svc.signer.public_jwk())
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "invalid_agent_card_signature")
