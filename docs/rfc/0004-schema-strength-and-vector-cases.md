# RFC-0004: JSON Schema 강도 보강 및 v2 골든 벡터 호환 케이스 확장

- **상태**: Draft (Human Exclusive Gate 승인 대기)
- **연결 이슈**: `klaw-lean4/klaw-spec#32`
- **미션 트랙**: `M0` (불변 명세·신뢰성)
- **적용 분류**: **메이저 계약 버전 상향 (`v2.0.0`, `contracts/v2/` · `schemas/v2/` · `vectors/v2/`)**. 프로젝트 오너 결정(2026-12-28, `klaw-spec#38#issuecomment-8126831096`) 및 [GOVERNANCE.md](../../GOVERNANCE.md) 파괴적 변경 정책(`Breaking Changes -> new major contract version v2`)에 따라 `v1.x` 패치로 취급하지 않는다. 동결된 `v1.0.0` 계약(`contracts/v1/`, `schemas/v1/`, `vectors/v1/`, `openapi/v1/`)은 바이트 단위로 불변 보존하며, 본 RFC 초안 PR에서는 어떠한 스키마·벡터·코드도 수정하지 않는다.

## 1. 동기 및 `v1.0.0` 기준선 실측 인벤토리

### 1.1 이미 해소된 항목 (`v1.0.0` 반영 완료)

1. **PR 본문·라벨 편집 시 governance 재검사 (`klaw-spec#32` 항목 1)**: `klaw-spec#36`(`2acb1cd3`)에서 `.github/workflows/ci.yml`의 `pull_request.types`에 `edited, labeled, unlabeled`가 반영되어 본문·라벨 변경 시 `pr-check`를 포함한 거버넌스 잡이 재실행된다.
2. **`sem_cache` 모듈의 `_meta`·플래그·해시 패턴 및 호환 벡터**: 동결 전 커밋(`d359adc`, `92fb2b9`)과 [0002-sem-cache-two-axis-meta-and-merkle-manifests.md](0002-sem-cache-two-axis-meta-and-merkle-manifests.md) §2.2에 의해 [sem_cache.schema.json](../../schemas/v1/sem_cache.schema.json)에는 이미 `SemMetaHeader._meta` `{"const": true, "type": "boolean"}`, `RulesSnapshot.schema` `{"const": 2}`, `has_future` `enum: [true, null]`, `art_dep_flags` `0..=3` 상한과 5개 허용 `(flag, seal)` 쌍(`0`/`none`, `1`/`unsealed`, `1`/`sha256:[0-9a-f]{16}`, `2`/`unsealed`, `3`/`unsealed`), 64자리·16자리 소문자 hex `pattern`, `minimum: 1`/`minItems: 1` 제약이 반영돼 있다. 또한 [sem_cache.jsonl](../../vectors/v1/sem_cache.jsonl)에는 레거시 6-튜플 헤더(8행)와 실패·미봉인 8-튜플(`art_dep_flags` `2`·`3` + `"unsealed"`, 9행)이 이미 수록되어 `crates/klaw-spec/src/sem_cache.rs` 단위 테스트로 검증된다.

### 1.2 동결 `v1.0.0`에 실제로 남아 있는 스키마 강도·벡터 격차

9개 `v1.0.0` 모듈(`schemas/v1/*.schema.json`, `vectors/v1/*.jsonl`)을 `crates/klaw-spec/src/*.rs`의 정규 타입 및 `validate()`와 전수 대조한 결과, 스키마만으로 검증하는 비-Rust 소비자가 무효 산출물을 수용할 수 있는 실제 격차는 다음과 같다(`INV-01`, `INV-03`, `INV-04`, `INV-10`):

| 모듈 (`v1` 스키마) | 현행 `v1` 스키마 상태 | Rust 검증기·도메인 요구사항 (`v2` 스키마 투영 대상) |
| --- | --- | --- |
| `store_export` | `schema_id`(3종 매니페스트), `source_manifest_sha256`, `ingest_fingerprint`, `ExportFileDigest.sha256`, `LeanLawInput.sha256`, `snap_date`, `effective`, `promulgated`, `law_id`/`bare_id`/`kind`/`mst`, `files` 맵 키, 카운트 하한이 무제약 `string`/`uint64` | 매니페스트별 `schema_id` `const`(`klaw.store.v2.{report_metrics,report_bundle,lean_export}`), 모든 SHA-256 필드 `^[0-9a-f]{64}$`, `snap_date` `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, `effective` `^[0-9]{8}$`, `promulgated` `^([0-9]{8})?$`(빈 문자열 허용), 식별자 토큰(`law_id`·`bare_id`·`kind`·`mst`·`src_law`·내부 `dst_law`) 공백·슬래시·`.`·`..`·제어문자 배제 `pattern`, `store_version`/`laws_count`/`active_laws_count`/`arts_count`/`LeanArtInput.jo`/카운트 맵 값 `minimum: 1`, `LeanLawInput.articles` `minItems: 1`, `inline_lean_conflicts_count` `maximum: 512`, `conflicts_by_grade` `propertyNames`(`^(A\|B\|C\|M\|Abstained)$`), 동반 `files` 필수 키 고정(`additionalProperties: false`, 비가변 파일 `bytes` `minimum: 1`) |
| `ast` | `ScopeEnvelope.hierarchy_level`이 `u8` 기본 범위(`0..=255`), `DocUid.{raw_id, mst}` 및 `UnitCoord` `ArtCode`(`items[1]`)가 무제약 `string` | `hierarchy_level` `maximum: 9`(`ScopeEnvelope::validate()` 일치), `DocUid.{raw_id, mst}` 및 `ArtCode` `minLength: 1` + 비제어 토큰 `pattern` |
| `verification` | `RecordId`("64 lowercase hex chars" 문서화)와 `FindingRecord.{rule_id, summary}`가 무제약 `string` (공개 타입 `ConflictCertificate.witness_digest` 등 미투영) | `RecordId` 및 다이제스트 필드 `^[0-9a-f]{64}$`, `rule_id`·`summary` `minLength: 1`(비공백), 컬렉션(`norm_ids` 등) `minItems: 1` |
| `store_abi` | `SectionDigest.{name, sha256}` 무제약 `string`, `StoreManifestHeader.schema_major` `0` 허용·`sections` 빈 배열 허용 | `SectionDigest.sha256` `^[0-9a-f]{64}$`, `SectionDigest.name` 비공백 안전 토큰, `schema_major` `minimum: 1`, `sections` `minItems: 1` |
| `snapshot` | `payload_sha256`, `snapshot_id`, `captured_at`, `source_revision`이 무제약 `string` | `payload_sha256` `^[0-9a-f]{64}$`, `snapshot_id`·`source_revision` 비공백 토큰(`minLength: 1`), `captured_at` RFC 3339 / ISO-8601 UTC 타임스탬프 `pattern` |
| `api_worker` | `InputPin.{spec_version, toolchain_sha256, payload_sha256}`가 무제약 `string` | `toolchain_sha256`·`payload_sha256` `^[0-9a-f]{64}$`, `spec_version` SemVer `pattern` |
| `bill_patch` · `sentence_ir` | `title`, `text`, `old_span`, `reading_id`, `modality`, `reason_code`, `envelope_reason` 등이 빈 문자열 허용, `operations`·`ops`·`readings`가 빈 배열 허용 | 식별자·이유 코드·제목·치환 대상(`old_span`) `minLength: 1`, `PartialAmendOp.operations`·`CrossLawAddendumPatch.ops`·`ParsedReadings.readings` `minItems: 1` |
| `sem_cache` | `SemManifestEntry.law_id`, `ShardManifestEntry.shard_file`, `RulesSnapshot.rules_ver`가 `minLength: 1`만 강제 | 경로 탈출(`/`, `\`, `.`, `..`)·공백·제어문자 배제 파일명 토큰 `pattern` 보강(`validate()` 일치) |
| 골든 벡터 전 모듈 | `vectors/v1/*.jsonl`이 `#[serde(deny_unknown_fields)]` 양성 레코드 원문만 수록해, 하위 저장소가 참조할 표준 음성(거부) 벡터 파일과 고정 거부 사유 코드가 없음 | `v1` 원문 포맷을 깨지 않는 `vectors/v2/<module>.neg.jsonl` 동반 음성 벡터 봉투 및 유한 `reason_code` 열거형 도입(`INV-10`) |

## 2. 제안 계약 (`v2.0.0`, 인간 승인 후 구현 PR에서 적용)

### 2.1 `v1` 불변 보존 및 `schemas/v2/` Draft-07 스키마 강화

- **불변 분리 원칙**: `contracts/v1/`, `schemas/v1/`, `vectors/v1/`, `openapi/v1/` 및 `klaw_spec::schema_v1_for::<T>()`는 수정하지 않는다(`INV-04`). 강화된 계약은 `contracts/v2/`, `schemas/v2/<module>.schema.json`, `vectors/v2/` 아래에 신설하며 JSON Schema 방언은 하위 검증기 호환성을 위해 Draft-07(`SchemaSettings::draft07()`)로 고정한다(`INV-01`, `INV-06`).
- **스트림·문서 식별자 버전 분리**: `vectors/v2/<module>.jsonl` 1행 `StreamHeader.schema_id`는 `klaw.spec.v2.<module>` `const`로, `store_export` 매니페스트 3종의 `schema_id`는 `klaw.store.v2.{report_metrics,report_bundle,lean_export}` `const`로 상향한다.
- **의미 검증 의무 명시 (JSON Schema 표현 한계)**: Draft-07 스키마로 표현할 수 없는 교차 필드·재계산·문맥 불변식은 각 `contracts/v2/<module>.md`에 **소비자 필수 의미 검증 의무**로 명문화하며, 스키마 통과만으로 의미 검증을 생략하는 소비자는 계약 위반으로 규정한다:
  1. 보존식·합계 일치: `Conservation`(`input == ok + failed + skipped`), `SemMetaHeader`(`rows == sum(n_rows)`, `arts.pos` 엄격 증가, `has_future` ↔ `arts.future` 양방향 동치), `MerkleManifestFooter`(`count <= total_rows`, `total_bytes >= count`), `StoreReportMetrics`/`LeanExportManifest`(카운트 맵 합계, `(total_units == 0) == (unique_units == 0)`, `arts_count >= laws_count`, `inline_lean_conflicts_count == min(conflicts_count, 512)`, `(bytes == 0) == (sha256 == EMPTY_FILE_SHA256) == (count == 0)`), `StreamHeader.expected_rows` == 실제 레코드 행 수.
  2. 암호학적 귀속·유일성: `_merkle_root`, `RulesSnapshot.content_sha256` 및 16-hex `rules_ver` ↔ `kb_json` 해시 재계산, `ReportBundleManifest` ↔ 동봉 `metrics.json` 봉투 일치(`validate_against_metrics`), Lean 동반 파일 재계수·`law_id` 유일성·`(jo, jo_br, ord)` 중복 배제(`validate_companion_law_records`).
  3. 달력·유니코드·파서 엄격성: 그레고리력 윤년·월별 일수 유효성(`CalendarDate`, `snap_date`, `effective`, `promulgated`), `ValidWindow`(`to >= from`), Windows 예약 파일명 스템(`CON`, `COM¹` 등) 및 외부 인용 표시명의 Unicode `Cf`/`Zl`/`Zp` 포맷 문자 배제, 모든 JSON 객체 수준의 **중복 키 거부 의무**(last-wins 파싱 금지).

### 2.2 `vectors/v2/` 양성·음성 대조 벡터 봉투 및 고정 `reason_code`

- **양성 벡터 (`vectors/v2/<module>.jsonl`)**: 1행 `StreamHeader`(`schema_id: "klaw.spec.v2.<module>"`) 뒤에 `#[serde(deny_unknown_fields)]` 정규 계약 레코드 원문 행을 수록한다(`sem_cache`의 레거시 6-튜플 양성 행·실패/미봉인 8-튜플 양성 행 포함).
- **음성 벡터 (`vectors/v2/<module>.neg.jsonl`)**: 양성 원문 스키마를 오염시키지 않도록 별도 파일로 분리하고, 1행 `StreamHeader`(`schema_id: "klaw.spec.v2.<module>.neg"`) 뒤에 다음 고정 봉투를 사용한다:
  ```json
  {"case_id": "sem_meta_false", "expect": "reject", "stage": "schema", "reason_code": "SCHEMA_CONST_MISMATCH", "record": {"record_kind": "sem_meta", "header": {"_meta": false}}}
  ```
  - `stage: "schema"`: Draft-07 JSON Schema 평가 단계에서 즉시 거부되어야 하는 케이스.
  - `stage: "semantic"`: Draft-07 JSON Schema는 통과하되 의미 검증(`validate()` / 엄격 중복 키 파서)에서 거부되어야 하는 대조 케이스(`INV-10`, 예: `_meta` 6-튜플에 2축 `version` 결합, `art_dep_flags=3`에 봉인 해시 결합, `2023-02-29` 비윤년 날짜, 잘못된 `_merkle_root`, 중복 JSON 키).
- **고정 `reason_code` 열거형**: 하위 저장소가 자유 서술형 Rust `Err(String)` 문구에 결합되지 않도록 거부 사유 코드를 유한 열거형으로 고정하고 Rust `validate_v2()`가 구조화된 오류 코드를 반환하도록 한다:
  - 스키마 단계(`SCHEMA_*`): `SCHEMA_CONST_MISMATCH`, `SCHEMA_PATTERN_MISMATCH`, `SCHEMA_BOUND_OUT_OF_RANGE`, `SCHEMA_REQUIRED_OR_UNKNOWN_FIELD`, `SCHEMA_TYPE_OR_VARIANT_MISMATCH`
  - 의미 단계(`SEMANTIC_*`): `SEMANTIC_DUPLICATE_JSON_KEY`, `SEMANTIC_VERSION_OR_SEAL_MISMATCH`, `SEMANTIC_CONSERVATION_OR_COUNT_MISMATCH`, `SEMANTIC_DIGEST_OR_MERKLE_MISMATCH`, `SEMANTIC_CALENDAR_OR_WINDOW_INVALID`, `SEMANTIC_UNSAFE_TOKEN_OR_FORMAT_CHAR`, `SEMANTIC_DUPLICATE_COLLECTION_KEY`

## 3. 호환성·병행 보존 및 다중 저장소 동기화 순서

- **병행 보존(Dual-Retention)으로 다이아몬드 의존 충돌 방지**: `klaw-verify` 등 하위 저장소가 `klaw-spec`과 `klaw-ingest`를 동시에 의존하고 `klaw-gov deps-check`가 저장소당 단일 태그 고정을 강제하므로, `klaw-spec` `v2.0.0` 릴리스는 기존 `v1` 모듈·`schemas/v1`·`vectors/v1`과 신규 `v2` 모듈·`schemas/v2`·`vectors/v2`를 **동시에 포함**한다. 이로써 각 하위 저장소는 위상 순서대로 `klaw-spec` 태그를 `v2.0.0`으로 올리면서 산출물 전환 시점을 안전하게 제어할 수 있다.
- **침묵 오독·암묵 승격 금지**: `v2` 소비자는 `klaw.spec.v1.*` / `klaw.store.v1.*` 산출물을 `v2`로 침묵 해석하지 않고 명시적 메이저 버전 불일치 오류(`SEMANTIC_VERSION_OR_SEAL_MISMATCH`)로 거부해야 한다(역방향도 동일). 단, `sem_cache` 내부의 단일축 레거시 6-튜플 슬라이스 재사용 강등(`Miss` 후 재파싱)은 `v2` 계약 내 명시된 하위 호환 규칙에 따라 유지한다.
- **전 저장소 위상 동기화 순서**:
  1. `klaw-spec`: 인간 승인 후 `v2` 타입·`schemas/v2`·`vectors/v2`·내장 Draft-07 검증기 구현 PR 병합 및 `v2.0.0` 태그 발행(`v1` 불변 회귀 통과).
  2. `klaw-ingest` 및 `klaw-parser`: `klaw-spec` `v2.0.0` 핀 상향 및 `snapshot`·`ast`·`bill_patch`·`sentence_ir` `v2` 벡터 고정 후 새 태그 발행.
  3. `klaw-verify`: `klaw-spec` `v2.0.0` + 신규 `klaw-ingest`/`klaw-parser` 태그 동시 상향, `verification`·`sem_cache` `v2` 양성·음성 벡터 고정 후 새 태그 발행.
  4. `klaw-store`: `klaw-spec` `v2.0.0` + 상위 태그 상향, `store_abi`·`store_export`(`klaw.store.v2.*`) 및 `api_worker` `v2` 방출·검증 전환.
  5. `klaw-lean4`: `Cargo.toml`, `Cargo.lock`, `repos.lock.json` 3개 파일의 하위 저장소 태그·리비전을 원자적으로 갱신하고 Lean 커널·번들 검증 게이트 통과.
  6. `klaw-web` 및 `klaw-infra`: 비-Rust/서빙·운영 소비자에서 `schemas/v2` + `vectors/v2/*.neg.jsonl` 검증 게이트 연동.

## 4. 검증 계획 (인간 승인 후 `v2` 구현 PR)

- **공급망 규칙(`INV-08`) 준수 결정론적 Draft-07 평가기 내장**: 현재 `klaw-spec` 워크스페이스는 `serde`, `serde_json`, `schemars`, `sha2`, `regex`만 의존하며 외부 JSON Schema 실행기 크레이트가 없다. 무거운 외부 의존성을 추가하지 않고 `crates/klaw-spec` 테스트/검증 모듈에 본 계약이 사용하는 Draft-07 키워드 서브셋(`type`, `const`, `enum`, `pattern`, `minimum`, `maximum`, `minLength`, `minItems`, `maxItems`, `required`, `properties`, `propertyNames`, `additionalProperties`, `items`, `allOf`/`anyOf`/`oneOf`, `$ref`)을 직접 평가하는 경량 결정론적 검증기를 구현해 `bash scripts/check.sh`(`cargo test --locked --workspace`)에 연결한다.
- **5중 `INV-10` 회귀 게이트**:
  1. `v1` 동결 불변 게이트: `schemas/v1/*.schema.json` 및 `vectors/v1/*.jsonl`의 SHA-256 다이제스트가 `v1.0.0`(`e306db9d`) 기준선과 바이트 단위로 동일한지 검사한다.
  2. `v2` 스키마 0-드리프트 게이트: `schema_v2_for::<T>()` 생성 결과와 체크인된 `schemas/v2/*.schema.json`의 완전 일치를 검사한다.
  3. 양성 벡터 왕복 게이트: `vectors/v2/*.jsonl` 전 행이 중복 키 거부 파서 → 내장 Draft-07 스키마 평가기 → Rust `validate_v2()` → 재직렬화 왕복을 모두 통과하는지 검사한다.
  4. 음성 벡터 단계·사유 대조 게이트: `vectors/v2/*.neg.jsonl` 전 행에 대해 `stage == "schema"` 케이스는 내장 Draft-07 평가기가 기대 `reason_code`로 거부하고, `stage == "semantic"` 케이스는 Draft-07 스키마를 통과한 뒤 엄격 파서/`validate_v2()`가 기대 `reason_code`로 거부하는지 검사한다(거부 단계가 뒤바뀌거나 다른 `reason_code`로 실패하면 테스트 실패).
  5. 거버넌스 전수 게이트: `klaw-gov`(`commit-check`, `pr-check`, `sensitive-scan`, `doc-path-check`, `deps-check`, `supply-chain-check`) 및 `bash scripts/check.sh` 전체 통과.

## 5. 결정 기록 및 승인 게이트

- **확정 사항 (2026-12-28)**: 본 RFC에 따른 스키마 강화 및 음성 벡터 도입은 `v1.x` 패치가 아닌 **메이저 버전 상향(`v2.0.0`)** 경로로 확정됐다(`klaw-spec#38#issuecomment-8126831096`).
- **Human Exclusive Gate 승인 요청 항목**:
  1. 1.2절의 9개 모듈별 `v2` 스키마 강화 범위 및 2.1절의 소비자 의미 검증 의무 목록 확정.
  2. 2.2절의 `vectors/v2/<module>.neg.jsonl` 봉투 구조와 `reason_code` 12종 열거형 확정.
  3. 3절의 `v1`+`v2` 병행 보존 전략 및 6단계 전 저장소 위상 동기화 순서 확정.
