# sigpass

> **Open agent identity, Poppy 1.0 pairwise unlinkable session, A2A v1.0.1 JWS Agent Card signer/verifier, and MCP 2026-07-28 OAuth 2.1 delegation bridge.**

[![CI](https://github.com/Sysruna/sigpass/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/sigpass/actions/workflows/ci.yml)
[![Contracts](https://github.com/Sysruna/sigpass/actions/workflows/contracts.yml/badge.svg)](https://github.com/Sysruna/sigpass/actions/workflows/contracts.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Key Capabilities

- **Poppy `1.0` Discovery & Pairwise Unlinkability**: SSRF-guarded `/.well-known/poppy.json` validator (`v0.4 ↔ v1.0`) and unlinkable pairwise `sub = HMAC-SHA256(owner_secret, target_origin)`.
- **A2A `v1.0.1` JWS Agent Card Signer & Verifier**: serves `/.well-known/agent-card.json` and verifies remote agent cards fail-closed (`POST /v1/a2a/verify-card`, `422 invalid_agent_card_signature`).
- **MCP `2026-07-28` OAuth 2.1 Resource Binding**: PKCE `S256`, RFC 8707 `resource` audience binding, RFC 9449 `DPoP`, and `v0.2.2` decision receipts.
- **Zero External Dependencies**: pure-stdlib RFC 8032 Ed25519 + RFC 7515 JWS + RFC 8785 JCS.

## Architecture & Ecosystem Boundaries

- **Identity & Sessions**: [`Sysruna/ufq-id`](https://github.com/Sysruna/ufq-id)
- **Persistent Secrets**: [`Sysruna/safedok`](https://github.com/Sysruna/safedok)
- **Policy & Delegation**: [`Sysruna/rolemd`](https://github.com/Sysruna/rolemd) · [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd)
- **1-Tap HITL & Ephemeral OTP**: [`Sysruna/knokup`](https://github.com/Sysruna/knokup)
- **1-Shot Handoff & Docking**: [`Sysruna/syncdok`](https://github.com/Sysruna/syncdok)
- **MSA Orchestrator**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon)

## Benchmarked OSS Patterns

- **`agentgateway/agentgateway` (`Apache-2.0`) & `a2aproject/A2A` (`Apache-2.0`)**: inspired A2A `v1.0.1` Agent Card JWS verification and strict OAuth 2.1 RFC 8707 audience binding.
- **`PrefectHQ/fastmcp` (`Apache-2.0`)**: inspired MCP tool `annotations` and `/ready` probes.

## Quickstart & Verification

```bash
python3 -m py_compile sigpass/*.py tests/*.py
PYTHONPATH=. python3 -m unittest discover -s tests -v
python3 tools/verify_contracts.py
python3 -m sigpass.cli serve --host 127.0.0.1 --port 8797
```

## License

Licensed under the [Apache License 2.0](LICENSE).

## RFC-001 (v2) Compatibility (`v0.3.0`)

RFC-001 (v2) friend card verification (`POST /v1/friends/verify-card` supporting signed A2A JWS cards, Sysruna URNs, SSRF-guarded HTTPS URLs, and `sysruna://friend?...` QR payloads).

---

Homepage: https://www.sysruna.com
