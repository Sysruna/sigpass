<p align="center">
  <img src="./assets/banner.svg" alt="sigpass — Poppy 1.0 & A2A v1.0.1 Identity Bridge" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/sigpass/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/sigpass/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/sigpass/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/Release-v0.3.0-6366f1?style=flat-square" alt="Release v0.3.0" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/sigpass"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fsigpass-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# sigpass

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/sigpass)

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

---

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
