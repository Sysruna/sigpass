# Sysruna / sigpass

Poppy `1.0` 쌍별 비연결 세션, A2A `v1.0.1` JWS 에이전트 카드 서명·검증 및 MCP OAuth 2.1 위임 브리지(`:8797`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/sigpass?lang=ko)

## 핵심 기능
- Poppy `1.0` 비연결 세션(`pp_*`) 및 A2A `v1.0.1` JWS 카드 서명·검증
- OAuth 2.1 브리지 및 `/.well-known/poppy.json` 디스커버리
- 서명 검증 기반 에이전트 온보딩 게이트

## 빠른 시작
```bash
git clone https://github.com/Sysruna/sigpass.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
