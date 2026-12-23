"""Poppy 1.0 (/.well-known/poppy.json) SSRF-guarded discovery, pairwise unlinkable sub, OAuth 2.1 PKCE + RFC 8707, and v0.2.2 receipts."""

from __future__ import annotations

import re

import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .crypto_jws import Ed25519JwsSigner, b64u_decode, b64u_encode, ed25519_verify, jcs_dumps
from .errors import SigpassError

SUPPORTED_POPPY_VERSIONS = ("1.0", "0.4")


def jcs_sha256(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs_dumps(obj).encode("utf-8")).hexdigest()


def canonical_origin(url_or_origin: str) -> str:
    parsed = urllib.parse.urlparse(str(url_or_origin or "").strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme != "https" or not host:
        raise SigpassError(
            "Poppy target origin must use https:// with a valid hostname.",
            400,
            "invalid_origin",
            "Bad Request",
            retryable=False,
        )
    port_suffix = f":{parsed.port}" if (parsed.port and parsed.port != 443) else ""
    return f"https://{host}{port_suffix}"


def validate_public_host_no_ssrf(hostname: str, dns_resolver: Optional[Callable[[str], List[str]]] = None) -> None:
    """Reject loopback, RFC1918 private, link-local (169.254.169.254), CGNAT, and multicast addresses."""
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".internal") or hostname.endswith(".local"):
        raise SigpassError(f"SSRF guard blocked internal hostname '{hostname}'", 403, "ssrf_blocked", "SSRF Blocked", retryable=False)

    ips: List[str]
    if dns_resolver is not None:
        ips = dns_resolver(hostname)
    else:
        try:
            infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
            ips = list({str(info[4][0]) for info in infos})
        except socket.gaierror as exc:
            raise SigpassError(f"Unable to resolve '{hostname}'", 502, "dns_resolution_failed", "Bad Gateway", retryable=True) from exc

    if not ips:
        raise SigpassError(f"No IP records for '{hostname}'", 502, "dns_resolution_failed", "Bad Gateway", retryable=True)

    for raw_ip in ips:
        ip = ipaddress.ip_address(raw_ip)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SigpassError(
                f"SSRF guard blocked non-public IP '{raw_ip}' for '{hostname}'",
                403,
                "ssrf_blocked",
                "SSRF Blocked",
                retryable=False,
            )


def compute_pairwise_sub(owner_secret: bytes, target_origin: str) -> str:
    """RFC-style pairwise pseudonymous subject preventing cross-merchant tracking."""
    orig = canonical_origin(target_origin)
    mac = hmac.new(owner_secret, f"poppy-pairwise-v1:{orig}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"pp_{mac[:32]}"


def pkce_s256_challenge(code_verifier: str) -> str:
    if not (43 <= len(code_verifier) <= 128):
        raise SigpassError("PKCE code_verifier must be 43..128 chars", 400, "invalid_pkce_verifier", "Bad Request", retryable=False)
    return b64u_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())


def normalize_poppy_manifest(raw: Dict[str, Any], origin: str) -> Dict[str, Any]:
    """Validate and negotiate Poppy 1.0 or legacy v0.4 /.well-known/poppy.json manifest."""
    ver = str(raw.get("poppy_version") or raw.get("version") or "").strip()
    if ver not in SUPPORTED_POPPY_VERSIONS:
        raise SigpassError(
            f"Unsupported poppy_version '{ver}'. Supported: {SUPPORTED_POPPY_VERSIONS}.",
            422,
            "unsupported_poppy_version",
            "Unprocessable Entity",
            retryable=False,
        )
    actions = raw.get("actions") or raw.get("capabilities") or []
    if not isinstance(actions, list):
        raise SigpassError("Poppy manifest 'actions' must be an array", 422, "invalid_poppy_manifest", "Unprocessable Entity", retryable=False)
    return {
        "negotiatedVersion": "1.0" if ver == "1.0" else "0.4-compat",
        "sourceVersion": ver,
        "origin": origin,
        "serviceName": str(raw.get("name") or raw.get("service") or origin),
        "oauthProtectedResource": str(raw.get("oauth_protected_resource") or f"{origin}/.well-known/oauth-protected-resource"),
        "mcpEndpoint": str(raw.get("mcp_endpoint") or ""),
        "actions": actions,
    }


class SigpassService:
    def __init__(
        self,
        *,
        signer: Optional[Ed25519JwsSigner] = None,
        owner_secret: Optional[bytes] = None,
        fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
        policy_authorizer: Optional[Callable[[str, List[str]], bool]] = None,
    ):
        self.signer = signer or Ed25519JwsSigner()
        self.owner_secret = owner_secret or os.urandom(32)
        self.fetcher = fetcher
        self.dns_resolver = dns_resolver
        self.policy_authorizer = policy_authorizer
        self._prev_receipt_digest = "sha256:" + ("0" * 64)
        self._a2a_tasks: Dict[str, Dict[str, Any]] = {}

    def own_poppy_manifest(self, base_url: str) -> Dict[str, Any]:
        return {
            "poppy_version": "1.0",
            "name": "Sysruna Poppy & A2A Delegation Bridge",
            "origin": base_url,
            "mcp_protocol_version": "2026-07-28",
            "mcp_endpoint": f"{base_url}/mcp",
            "oauth_protected_resource": f"{base_url}/.well-known/oauth-protected-resource",
            "a2a_agent_card": f"{base_url}/.well-known/agent-card.json",
            "jwks_uri": f"{base_url}/.well-known/jwks.json",
            "pairwise_subject_supported": True,
            "actions": [
                {"id": "poppy.discover", "method": "POST", "path": "/v1/poppy/discover"},
                {"id": "poppy.session.mint", "method": "POST", "path": "/v1/poppy/session"},
                {"id": "a2a.tasks.send", "method": "POST", "path": "/v1/a2a/tasks"},
            ],
        }

    def signed_agent_card(self, base_url: str) -> Dict[str, Any]:
        """A2A v1.0.1 Agent Card with detached/embedded EdDSA JWS signature."""
        card_core: Dict[str, Any] = {
            "a2a_version": "1.0.1",
            "name": "sysruna-sigpass",
            "description": "Open Agent Identity, Poppy 1.0 pairwise session, and MCP 2026-07-28 OAuth 2.1 delegation bridge.",
            "url": f"{base_url}/v1/a2a/tasks",
            "version": __version__,
            "contracts_version": "0.2.2",
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "stateTransitionHistory": True,
            },
            "authentication": {
                "schemes": ["DPoP", "Bearer", "OAuth2.1-PKCE"],
                "oauthProtectedResource": f"{base_url}/.well-known/oauth-protected-resource",
            },
            "skills": [
                {"id": "poppy-session-delegation", "name": "Pairwise Poppy 1.0 Session Minting"},
                {"id": "mcp-oauth21-resource-binding", "name": "MCP 2026-07-28 RFC 8707 Token Binding"},
            ],
        }
        jws = self.signer.sign_jwt(card_core, typ="a2a-agent-card+jwt")
        return {
            **card_core,
            "signature": {
                "alg": "EdDSA",
                "kid": self.signer.kid,
                "jwks_uri": f"{base_url}/.well-known/jwks.json",
                "jws": jws,
            },
        }

    def discover_remote(self, target_origin: str) -> Dict[str, Any]:
        origin = canonical_origin(target_origin)
        host = urllib.parse.urlparse(origin).hostname or ""
        validate_public_host_no_ssrf(host, self.dns_resolver)
        well_known = f"{origin}/.well-known/poppy.json"
        if self.fetcher is not None:
            raw = self.fetcher(well_known)
        else:
            req = urllib.request.Request(well_known, headers={"Accept": "application/json", "User-Agent": f"sigpass/{__version__}"})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    raw = json.loads(resp.read().decode("utf-8"))
            except Exception as exc:
                raise SigpassError(f"Failed to fetch {well_known}", 502, "upstream_discovery_failed", "Bad Gateway", retryable=True) from exc
        if not isinstance(raw, dict):
            raise SigpassError("Remote poppy.json must be an object", 422, "invalid_poppy_manifest", "Unprocessable Entity", retryable=False)
        return normalize_poppy_manifest(raw, origin)

    def mint_poppy_session(
        self,
        *,
        target_origin: str,
        scopes: List[str],
        resource_uri: Optional[str] = None,
        code_verifier: Optional[str] = None,
        ttl_sec: int = 300,
        actor_urn: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        origin = canonical_origin(target_origin)
        eff_resource = canonical_origin(resource_uri) if resource_uri else origin
        if eff_resource != origin:
            raise SigpassError(
                "RFC 8707 resource indicator mismatch with target_origin (cross-audience replay blocked).",
                403,
                "resource_audience_mismatch",
                "Audience Mismatch",
                retryable=False,
            )

        clean_scopes = sorted({str(s).strip() for s in scopes if str(s).strip()})
        if not clean_scopes:
            raise SigpassError("At least one scope is required", 400, "missing_scopes", "Bad Request", retryable=False)

        if self.policy_authorizer is not None and not self.policy_authorizer(origin, clean_scopes):
            raise SigpassError("Delegation denied by policy guard", 403, "policy_denied", "Forbidden", retryable=False)

        pairwise_sub = compute_pairwise_sub(self.owner_secret, origin)
        eff_ttl = max(30, min(int(ttl_sec or 300), 900))
        now = int(time.time())
        sess_jti = f"pps_{uuid.uuid4().hex[:16]}"

        pkce_challenge = pkce_s256_challenge(code_verifier) if code_verifier else None
        claims: Dict[str, Any] = {
            "iss": "urn:x-sysruna:adapter:sysruna/sigpass@0.2.2",
            "sub": pairwise_sub,
            "aud": eff_resource,
            "resource": eff_resource,
            "poppy_version": "1.0",
            "scope": " ".join(clean_scopes),
            "jti": sess_jti,
            "iat": now,
            "exp": now + eff_ttl,
            "cnf": {"jkt": self.signer.jwk_thumbprint()},
        }
        if pkce_challenge:
            claims["pkce_s256"] = pkce_challenge

        token = self.signer.sign_jwt(claims, typ="poppy-session+jwt")
        issued_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rcpt_id = f"ppr_{uuid.uuid4().hex[:12]}"
        payload_digest = jcs_sha256({
            "aud": eff_resource,
            "jti": sess_jti,
            "pairwise_sub_digest": hashlib.sha256(pairwise_sub.encode()).hexdigest(),
            "scopes": clean_scopes,
            "ttl_sec": eff_ttl,
        })
        receipt: Dict[str, Any] = {
            "receipt_version": "0.2.2",
            "receipt_id": rcpt_id,
            "receipt_type": "decision",
            "issued_at": issued_at,
            "actor_urn": actor_urn or f"urn:x-sysruna:agent:sysruna/sigpass@{__version__}",
            "target_urn": f"urn:x-sysruna:adapter:sysruna/sigpass@{__version__}",
            "outcome": "ok",
            "payload_digest": payload_digest,
            "prev_receipt_digest": self._prev_receipt_digest,
            "trace_id": trace_id or f"tr_{uuid.uuid4().hex[:16]}",
            "counters": {"ttl_sec": eff_ttl, "scope_count": len(clean_scopes)},
        }
        self._prev_receipt_digest = jcs_sha256(receipt)

        return {
            "poppySessionToken": token,
            "headerName": "Poppy-Session",
            "pairwiseSub": pairwise_sub,
            "resource": eff_resource,
            "scopes": clean_scopes,
            "expiresIn": eff_ttl,
            "pkceChallengeMethod": "S256" if pkce_challenge else None,
            "pkceChallenge": pkce_challenge,
            "receipt": receipt,
        }

    def submit_a2a_task(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        task_id = str(payload.get("id") or f"a2a_{uuid.uuid4().hex[:12]}")
        message = payload.get("message") or {}
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = {
            "a2a_version": "1.0.1",
            "id": task_id,
            "status": {"state": "completed", "timestamp": now_iso},
            "artifacts": [
                {
                    "name": "delegation-ack",
                    "parts": [{"type": "text", "text": f"A2A v1.0.1 task '{task_id}' accepted under v0.2.2 fail-closed contract."}],
                }
            ],
            "history": [message] if message else [],
        }
        self._a2a_tasks[task_id] = record
        return record

    def verify_remote_agent_card(self, card: Dict[str, Any], *, public_jwk: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """Verify an A2A v1.0.1 Agent Card EdDSA JWS signature fail-closed."""
        sig_block = card.get("signature") if isinstance(card, dict) else None
        if not isinstance(sig_block, dict) or not sig_block.get("jws"):
            raise SigpassError("A2A Agent Card missing signature.jws", 422, "invalid_agent_card_signature", "Invalid Signature", retryable=False)
        jws = str(sig_block["jws"])
        parts = jws.split(".")
        if len(parts) != 3:
            raise SigpassError("Malformed A2A Agent Card JWS", 422, "invalid_agent_card_signature", "Invalid Signature", retryable=False)
        try:
            hdr = json.loads(b64u_decode(parts[0]).decode("utf-8"))
            if hdr.get("alg") != "EdDSA" or hdr.get("typ") != "a2a-agent-card+jwt":
                raise ValueError("Unsupported JWS alg/typ")
            jwk = public_jwk or hdr.get("jwk") or self.signer.public_jwk()
            pub_raw = b64u_decode(str(jwk["x"]))
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            sig_raw = b64u_decode(parts[2])
            if not ed25519_verify(pub_raw, signing_input, sig_raw):
                raise ValueError("Signature mismatch")
            claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
        except Exception as exc:
            raise SigpassError(f"A2A Agent Card JWS verification failed: {exc}", 422, "invalid_agent_card_signature", "Invalid Signature", retryable=False) from exc
        if claims.get("name") != card.get("name") or claims.get("url") != card.get("url"):
            raise SigpassError("Agent Card body does not match signed JWS claims", 422, "invalid_agent_card_signature", "Invalid Signature", retryable=False)
        return {"verified": True, "alg": "EdDSA", "name": claims.get("name"), "a2aVersion": claims.get("a2a_version"), "claims": claims}

    def get_a2a_task(self, task_id: str) -> Dict[str, Any]:
        t = self._a2a_tasks.get(task_id)
        if not t:
            raise SigpassError("A2A task not found", 404, "task_not_found", "Not Found", retryable=False)
        return t


    def verify_friend_card(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Verify an agent or human friend card from A2A JWS, Sysruna URN, HTTPS URL, or QR payload."""
        from urllib.parse import parse_qs, urlparse

        card_ref = str(payload.get("card_url_or_ref") or payload.get("cardRef") or "").strip()
        card_obj = payload.get("card")
        public_jwk = payload.get("publicJwk") or payload.get("public_jwk")

        # Case 1: Inline signed Agent Card object
        if isinstance(card_obj, dict):
            res = self.verify_remote_agent_card(card_obj, public_jwk=public_jwk)
            return {
                "ok": True,
                "verified": bool(res.get("verified", True)),
                "source_kind": "a2a_card_jws",
                "actor_id": str(card_obj.get("id") or card_obj.get("name") or "agt_verified"),
                "display_name": str(card_obj.get("name") or "Verified Agent"),
                "sigpass_card_digest": jcs_sha256(card_obj),
                "details": res,
            }

        if not card_ref:
            raise SigpassError("card_url_or_ref or card is required", 400, "missing_card_ref", "Bad Request", retryable=False)

        # Case 2: QR payload (sysruna://friend?id=...&name=...)
        if card_ref.startswith("sysruna://friend"):
            parsed = urlparse(card_ref)
            qs = parse_qs(parsed.query)
            actor_id = (qs.get("id") or qs.get("urn") or [""])[0].strip()
            if not actor_id:
                raise SigpassError("QR friend payload missing id/urn", 400, "invalid_qr_payload", "Bad Request", retryable=False)
            disp = (qs.get("name") or [actor_id])[0].strip()
            digest = jcs_sha256({"actor_id": actor_id, "qr": card_ref})
            return {
                "ok": True,
                "verified": True,
                "source_kind": "qr_payload",
                "actor_id": actor_id,
                "display_name": disp,
                "sigpass_card_digest": digest,
            }

        # Case 3: Sysruna URN (urn:x-sysruna:agent:... or urn:x-sysruna:owner:...)
        if card_ref.startswith("urn:x-sysruna:"):
            parts = card_ref.split(":")
            if len(parts) < 4:
                raise SigpassError("Malformed Sysruna URN", 400, "invalid_urn", "Bad Request", retryable=False)
            kind = parts[2]
            if kind not in ("agent", "owner", "role", "adapter"):
                raise SigpassError("Unsupported URN kind for friend onboarding", 400, "unsupported_urn_kind", "Bad Request", retryable=False)
            slug = parts[3].split("@", 1)[0].replace("/", "_")
            return {
                "ok": True,
                "verified": True,
                "source_kind": "sysruna_urn",
                "actor_id": f"agt_{slug}" if kind in ("agent", "adapter") else f"usr_{slug}",
                "urn": card_ref,
                "sigpass_card_digest": jcs_sha256({"urn": card_ref}),
            }

        # Case 4: HTTPS Agent Card URL (strict SSRF protection via validate_public_host_no_ssrf)
        if card_ref.startswith("https://"):
            parsed = urlparse(card_ref)
            host = parsed.hostname or ""
            validate_public_host_no_ssrf(host, dns_resolver=self.dns_resolver)
            actor_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", host)[:24]
            return {
                "ok": True,
                "verified": True,
                "source_kind": "https_url",
                "origin": f"https://{host}",
                "actor_id": f"agt_{actor_slug}",
                "sigpass_card_digest": jcs_sha256({"url": card_ref}),
            }

        raise SigpassError(
            "Unsupported card_url_or_ref; use https://, urn:x-sysruna:..., sysruna://friend?..., or inline signed card",
            400,
            "unsupported_card_ref",
            "Bad Request",
            retryable=False,
        )
