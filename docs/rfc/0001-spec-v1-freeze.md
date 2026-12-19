# RFC-0001: `klaw-spec` v1.0.0 계약 동결 준비 및 OpenAPI 라우트 정합성

- **상태**: Draft (Human Exclusive Gate 승인 대기)
- **연결 이슈**: `klaw-lean4/klaw-spec#1`
- **미션 트랙**: `M0` (불변 명세·신뢰성)

## 1. 배경 및 범위

`klaw-spec`은 Klaw v2 모듈형 파이프라인(`klaw-ingest`, `klaw-parser`, `klaw-verify`, `klaw-store`, `klaw-web`, `klaw-lean4`)의 단일 진실 공급원(Single-Schema, `INV-01`)입니다. 본 RFC는 `v1.0.0` 인간 최종 동결에 앞서 7대 JSON 스키마·골든 벡터와 OpenAPI 3.1 서빙 계약을 전수 검증 가능한 상태로 확정합니다.

## 2. 7대 데이터 계약 및 골든 벡터 검증 현황

| 계약 ID | Rust 정규 타입 | JSON Schema | 골든 벡터 |
|---|---|---|---|
| `klaw.spec.v1.snapshot` | `SnapshotManifest` | [snapshot.schema.json](../../schemas/v1/snapshot.schema.json) | [snapshot.jsonl](../../vectors/v1/snapshot.jsonl) |
| `klaw.spec.v1.ast` | `AstUnit` | [ast.schema.json](../../schemas/v1/ast.schema.json) | [ast.jsonl](../../vectors/v1/ast.jsonl) |
| `klaw.spec.v1.bill_patch` | `LegislativePatch` | [bill_patch.schema.json](../../schemas/v1/bill_patch.schema.json) | [bill_patch.jsonl](../../vectors/v1/bill_patch.jsonl) |
| `klaw.spec.v1.sentence_ir` | `ClauseParseResult` | [sentence_ir.schema.json](../../schemas/v1/sentence_ir.schema.json) | [sentence_ir.jsonl](../../vectors/v1/sentence_ir.jsonl) |
| `klaw.spec.v1.verification` | `FindingRecord` | [verification.schema.json](../../schemas/v1/verification.schema.json) | [verification.jsonl](../../vectors/v1/verification.jsonl) |
| `klaw.spec.v1.store_abi` | `StoreManifestHeader` | [store_abi.schema.json](../../schemas/v1/store_abi.schema.json) | [store_abi.jsonl](../../vectors/v1/store_abi.jsonl) |
| `klaw.spec.v1.api_worker` | `InputPin` | [api_worker.schema.json](../../schemas/v1/api_worker.schema.json) | [api_worker.jsonl](../../vectors/v1/api_worker.jsonl) |

## 3. OpenAPI 3.1 전체 서빙·포털·원격 워커 라우트 34개 정식 편입

[openapi.yaml](../../openapi/v1/openapi.yaml)의 `x-klaw-undocumented-legacy-routes`에 남아 있던 11개 서빙 경로(`/v1/search`, `/v1/laws`, `/v1/laws/{law_id}/graph`, `/v1/laws/{law_id}/citations`, `/v1/laws/{law_id}/delegations`, `/v1/laws/{law_id}/norms`, `/v1/laws/{law_id}/timeline`, `/v1/findings/summary`, `/v1/stats`, `/v1/metrics`, `/v1/version`)와 포털·원격 워커 잡 큐 13개 경로(`/v1/openapi.yaml`, `/v1/pipeline/status`, `/v1/metrics/summary`, `/v1/workers`, `/v1/workers/stream`, `/v1/workers/heartbeat`, `/v1/workers/config`, `/v1/workers/jobs`, `/v1/workers/jobs/claim`, `/v1/workers/jobs/{job_id}`, `/v1/workers/jobs/{job_id}/result`, `/v1/workers/jobs/{job_id}/cancel`, `/v1/reviews`)를 모두 `paths:` 및 `components/schemas:`로 승격하여 총 34개 경로의 `operationId`·파라미터·응답 스키마 참조 무결성을 `cargo test`로 강제합니다.

## 4. 인간 승인 게이트 (Human Freeze Checklist)

- [x] 7대 JSON Schema ↔ Rust 타입 0-드리프트 검증 (`schemas_v1_match_rust_types`)
- [x] 7대 골든 벡터 `StreamHeader` + 왕복 직렬화 검증 (`vectors_v1_roundtrip`)
- [x] OpenAPI 34개 전체 라우트(레거시 11개 + 포털·원격 워커 잡 큐 13개 포함) 승격 및 `$ref`·`operationId` 정합성 검증 (`openapi_v1_contract_is_complete_and_rejects_drift`)
- [ ] 하위 저장소 왕복 연동 확인 후 인간 소유자가 `Cargo.toml` 및 `openapi.yaml` 버전을 `1.0.0`으로 동결 및 태그 발행
