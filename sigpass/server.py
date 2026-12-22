"""HTTP API server for sigpass (Poppy 1.0, A2A v1.0.1 JWS Agent Card, MCP 2026-07-28 OAuth 2.1)."""

from __future__ import annotations

import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__
from .errors import SigpassError
from .mcp_server import SigpassMCPServer
from .poppy import SigpassService

A2A_TASK_RE = re.compile(r"^/v1/a2a/tasks/([A-Za-z0-9_.-]+)$")


def build_manifest() -> Dict[str, Any]:
    return {
        "name": "sigpass",
        "service_urn": f"urn:x-sysruna:adapter:sysruna/sigpass@{__version__}",
        "version": __version__,
        "contracts_version": "0.2.2",
        "mcp_protocol_version": "2026-07-28",
        "poppy_version": "1.0",
        "a2a_version": "1.0.1",
        "status": "public",
        "layer": "identity",
        "repository": "https://github.com/Sysruna/sigpass",
        "license": "Apache-2.0",
        "summary": "Open agent identity, Poppy 1.0 pairwise session, A2A v1.0.1 JWS Agent Card, and MCP 2026-07-28 OAuth 2.1 delegation bridge.",
        "interfaces": ["http", "mcp", "a2a", "poppy"],
        "healthPath": "/health",
        "readyPath": "/ready",
        "mcpEndpoint": "/mcp",
        "authModes": ["dpop", "bearer", "ufq-id", "oauth2.1"],
        "mcpTools": ["sigpass_discover", "sigpass_mint_session", "sigpass_agent_card", "sigpass_verify_card"],
    }


class _SigpassServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        addr: Tuple[str, int],
        handler_cls,
        svc: SigpassService,
        *,
        api_token: Optional[str] = None,
        ufq_verifier: Optional[Callable[[str, str], bool]] = None,
    ):
        self.svc = svc
        self.mcp = SigpassMCPServer(svc)
        self.api_token = api_token
        self.ufq_verifier = ufq_verifier
        super().__init__(addr, handler_cls)


class SigpassHandler(BaseHTTPRequestHandler):
    server: _SigpassServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _base_url(self) -> str:
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
        host = (self.headers.get("Host") or "localhost").strip()
        return f"{proto}://{host}"

    def _send(self, status: int, obj: Dict[str, Any], content_type: str = "application/json; charset=utf-8", extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 262_144:
            raise SigpassError("Payload too large", 413, "payload_too_large", "Payload Too Large", retryable=False)
        try:
            obj = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as exc:
            raise SigpassError("Invalid JSON body", 400, "invalid_json", "Bad Request", retryable=False) from exc
        if not isinstance(obj, dict):
            raise SigpassError("JSON body must be an object", 400, "invalid_json", "Bad Request", retryable=False)
        return obj

    def _check_auth(self) -> None:
        ufq_id = (self.headers.get("X-UFQ-ID") or "").strip()
        ufq_sess = (self.headers.get("X-UFQ-Session") or "").strip()
        if ufq_id or ufq_sess:
            if self.server.ufq_verifier and self.server.ufq_verifier(ufq_sess, ufq_id):
                return
            raise SigpassError("Invalid UFQ-ID session", 401, "unauthorized", "Unauthorized", retryable=False)
        if self.server.api_token:
            auth = (self.headers.get("Authorization") or "").strip()
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(tok, self.server.api_token):
                raise SigpassError("Authentication required", 401, "unauthorized", "Unauthorized", retryable=False)

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        base_u = self._base_url()
        try:
            if method == "GET" and path in ("/health", "/healthz"):
                self._send(200, {"ok": True, "service": "sigpass", "version": __version__, "contractsVersion": "0.2.2", "poppyVersion": "1.0", "a2aVersion": "1.0.1"})
                return
            if method == "GET" and path in ("/ready", "/readyz"):
                self._send(200, {"ok": True, "ready": True, "service": "sigpass", "version": __version__})
                return
            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send(200, build_manifest())
                return
            if method == "GET" and path == "/.well-known/poppy.json":
                self._send(200, self.server.svc.own_poppy_manifest(base_u))
                return
            if method == "GET" and path == "/.well-known/agent-card.json":
                self._send(200, self.server.svc.signed_agent_card(base_u))
                return
            if method == "GET" and path == "/.well-known/jwks.json":
                self._send(200, self.server.svc.signer.jwks())
                return
            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                self._send(200, {
                    "resource": base_u,
                    "bearer_methods_supported": ["header"],
                    "dpop_signing_alg_values_supported": ["EdDSA"],
                    "code_challenge_methods_supported": ["S256"],
                    "resource_indicators_supported": True,
                    "mcp_protocol_version": "2026-07-28",
                    "resource_documentation": "https://github.com/Sysruna/sigpass",
                })
                return
            if method == "POST" and path == "/mcp":
                b = self._read_json()
                if b.get("method") != "server/discover":
                    self._check_auth()
                resp = self.server.mcp.handle_message(b)
                self._send(200, resp or {"jsonrpc": "2.0", "result": None})
                return

            self._check_auth()
            if method == "POST" and path == "/v1/poppy/discover":
                b = self._read_json()
                self._send(200, self.server.svc.discover_remote(str(b.get("targetOrigin") or "")))
                return
            if method == "POST" and path in ("/v1/poppy/session", "/v1/sessions"):
                b = self._read_json()
                trace_hdr = (self.headers.get("X-Trace-Id") or self.headers.get("X-Request-Id") or "").strip() or None
                res = self.server.svc.mint_poppy_session(
                    target_origin=str(b.get("targetOrigin") or ""),
                    scopes=[str(x) for x in (b.get("scopes") or [])],
                    resource_uri=b.get("resourceUri"),
                    code_verifier=b.get("codeVerifier"),
                    ttl_sec=int(b.get("ttlSec") or 300),
                    actor_urn=b.get("actorUrn"),
                    trace_id=b.get("traceId") or trace_hdr,
                )
                self._send(200, res)
                return
            if method == "POST" and path == "/v1/a2a/verify-card":
                b = self._read_json()
                self._send(200, self.server.svc.verify_remote_agent_card(dict(b.get("card") or b), public_jwk=b.get("publicJwk")))
                return
            if method == "POST" and path == "/v1/a2a/tasks":
                self._send(200, self.server.svc.submit_a2a_task(self._read_json()))
                return
            m_task = A2A_TASK_RE.match(path)
            if method == "GET" and m_task:
                self._send(200, self.server.svc.get_a2a_task(m_task.group(1)))
                return
            raise SigpassError("Not found", 404, "not_found", "Not Found", retryable=False)
        except SigpassError as exc:
            extra = {"WWW-Authenticate": 'DPoP algs="EdDSA", realm="sigpass"'} if exc.status == 401 else None
            self._send(exc.status, exc.to_problem(path), content_type="application/problem+json; charset=utf-8", extra_headers=extra)
        except Exception:
            err = SigpassError("Internal server error", 500, "internal_error", "Internal Server Error", retryable=True)
            self._send(500, err.to_problem(path), content_type="application/problem+json; charset=utf-8")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")


def create_server(svc: SigpassService, host: str = "127.0.0.1", port: int = 8797, **kwargs: Any) -> _SigpassServer:
    return _SigpassServer((host, port), SigpassHandler, svc, **kwargs)
