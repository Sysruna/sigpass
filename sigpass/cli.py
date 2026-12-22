"""CLI entrypoint for sigpass."""

from __future__ import annotations

import argparse
import hashlib
import os

from .mcp_server import SigpassMCPServer
from .poppy import SigpassService
from .server import create_server


def main() -> int:
    p = argparse.ArgumentParser(prog="sigpass", description="Poppy 1.0, A2A v1.0.1 & MCP 2026-07-28 OAuth 2.1 bridge.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--host", default=os.environ.get("SIGPASS_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("SIGPASS_PORT", "8797")))
    sub.add_parser("mcp")
    args = p.parse_args()

    raw_secret = os.environ.get("POPPY_OWNER_SECRET", "").strip()
    owner_sec = hashlib.sha256(raw_secret.encode("utf-8")).digest() if raw_secret else None
    svc = SigpassService(owner_secret=owner_sec)
    if args.cmd == "mcp":
        SigpassMCPServer(svc).serve_stdio()
        return 0
    srv = create_server(svc, host=args.host, port=args.port, api_token=os.environ.get("SIGPASS_API_TOKEN") or None)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
