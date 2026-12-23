# Changelog


## [0.3.0] - 2026-12-24

- RFC-001 (v2) friend card verification (`POST /v1/friends/verify-card` supporting signed A2A JWS cards, Sysruna URNs, SSRF-guarded HTTPS URLs, and `sysruna://friend?...` QR payloads).
- Synced `schemas/contracts/contracts.lock.json` with RFC-001 (v2) `v0.3.0` wire schemas (base `0.2.2` contracts unchanged).

## [0.2.2] - 2026-12-22
- Initial public Apache-2.0 release of `sigpass` under `Sysruna`.
- Added `/ready` (`/readyz`) readiness probe, FastMCP-style MCP tool `annotations`, and benchmarked hardening upgrades.
