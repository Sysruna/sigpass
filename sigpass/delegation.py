# SPDX-License-Identifier: Apache-2.0
"""Poppy 0.4/1.0 version negotiation, CIMD client ID guard & RFC 8693 token exchange."""
from __future__ import annotations
import hashlib, ipaddress, secrets
from typing import Any
from urllib.parse import urlparse

def negotiate_poppy_version(doc: dict[str, Any]) -> dict[str, Any]:
    raw = str(doc.get("poppy_version") or doc.get("version") or "1.0").strip()
    if raw.startswith("0.4"):
        return {"supported": True, "negotiated": "0.4", "mode": "legacy-compat"}
    if raw.startswith("1."):
        return {"supported": True, "negotiated": "1.0", "mode": "native"}
    return {"supported": False, "negotiated": None, "mode": "unsupported"}

def validate_cimd_client_id(url: str) -> tuple[bool, str]:
    p = urlparse(str(url or "").strip())
    if p.scheme != "https":
        return False, "cimd_requires_https"
    host = (p.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain"):
        return False, "cimd_invalid_host"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return False, "cimd_private_ip_blocked"
    except ValueError:
        pass
    return True, "ok"

def exchange_token_rfc8693(subject_token: str, target_audience: str, scope: str = "read") -> dict[str, Any]:
    if not subject_token or not target_audience:
        raise ValueError("subject_token_and_audience_required")
    digest = hashlib.sha256(f"{target_audience}:{scope}:{secrets.token_hex(16)}".encode()).hexdigest()
    return {
        "access_token": f"ex_{digest[:40]}",
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "DPoP",
        "audience": target_audience,
        "scope": scope,
        "passthrough": False,
    }
