"""Stateless MCP 2026-07-28 + stdio JSON-RPC 2.0 server for sigpass (Poppy 1.0, A2A v1.0.1, OAuth 2.1)."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .errors import SigpassError
from .poppy import SigpassService

MCP_PROTOCOL_VERSION = "2026-07-28"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "sigpass_discover",
        "description": "Discover and validate a remote /.well-known/poppy.json (Poppy 1.0 / v0.4) with SSRF protection.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"targetOrigin": {"type": "string"}},
            "required": ["targetOrigin"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sigpass_mint_session",
        "description": "Mint an unlinkable pairwise Poppy-Session JWS bound to RFC 8707 resource and emit a v0.2.2 receipt.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "targetOrigin": {"type": "string"},
                "scopes": {"type": "array", "items": {"type": "string"}},
                "resourceUri": {"type": "string"},
                "ttlSec": {"type": "integer"},
            },
            "required": ["targetOrigin", "scopes"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sigpass_agent_card",
        "description": "Return the JWS-signed A2A v1.0.1 Agent Card for this control plane.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sigpass_verify_card",
        "description": "Verify an A2A v1.0.1 Agent Card EdDSA JWS signature fail-closed.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "card": {"type": "object"},
                "publicJwk": {"type": "object"},
            },
            "required": ["card"],
            "additionalProperties": False,
        },
    },
]


class SigpassMCPServer:
    def __init__(self, svc: SigpassService):
        self.svc = svc

    def discover_payload(self) -> Dict[str, Any]:
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "stateless": True,
            "contractsVersion": "0.2.2",
            "serverInfo": {
                "name": "sigpass",
                "version": __version__,
                "serviceUrn": f"urn:x-sysruna:adapter:sysruna/sigpass@{__version__}",
            },
            "capabilities": {"tools": {"listChanged": False}, "statelessDiscovery": True},
            "oauthProtectedResource": "/.well-known/oauth-protected-resource",
            "tools": TOOLS,
        }

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "notifications/initialized":
            return None
        if method == "server/discover":
            return {"jsonrpc": "2.0", "id": mid, "result": self.discover_payload()}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "sigpass", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                if name == "sigpass_discover":
                    res = self.svc.discover_remote(str(args.get("targetOrigin") or ""))
                elif name == "sigpass_mint_session":
                    res = self.svc.mint_poppy_session(
                        target_origin=str(args.get("targetOrigin") or ""),
                        scopes=[str(x) for x in (args.get("scopes") or [])],
                        resource_uri=args.get("resourceUri"),
                        ttl_sec=int(args.get("ttlSec") or 300),
                    )
                elif name == "sigpass_agent_card":
                    res = self.svc.signed_agent_card("https://www.sysruna.com")
                elif name == "sigpass_verify_card":
                    res = self.svc.verify_remote_agent_card(dict(args.get("card") or {}), public_jwk=args.get("publicJwk"))
                else:
                    raise SigpassError(f"Unknown tool: {name}", 404, "unknown_tool", retryable=False)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "isError": False}}
            except SigpassError as exc:
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(exc.to_problem())}], "isError": True}}
        return None if mid is None else {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_message(json.loads(line))
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
