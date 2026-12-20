# RFC-0003: `klaw-store` export `schema_id` 3종 v1 계약 등록

- **상태**: Draft (Human Exclusive Gate 승인 대기)
- **연결 이슈**: `klaw-lean4/klaw-spec#4`
- **미션 트랙**: `M0` (불변 명세·신뢰성)
- **적용 분류**: `v1.x` 가산(Additive) 계약 모듈 (`store_export`)

## 1. 동기

`klaw-store` `export-report`/`export-lean`이 방출하는
`klaw.store.v1.{report_metrics,report_bundle,lean_export}` 식별자가 spec
계약에 없어 소비자가 동결 스키마로 취급할 수 없었다(`INV-01`). 현행
식별자를 그대로 정규 채택한다(네임스페이스 변경 없음).

## 2. 계약

- 정규 타입·검증: `crates/klaw-spec/src/store_export.rs`, JSON Schema
  `schemas/v1/store_export.schema.json`, 골든 벡터
  `vectors/v1/store_export.jsonl`. `deny_unknown_fields`로 미지 필드를
  거부하고, 미등록·구버전 `schema_id`는 명시적 버전 오류로 거부한다.
- 카운트 필드는 플랫폼 의존 `usize`가 아닌 `u64`로 고정한다.
- **세대 지문 귀속**: 세 산출물 모두 `source_manifest_sha256`(출처 스토어
  `manifest.v{N}.json`의 64-hex SHA-256, 선택 `ingest_fingerprint`)를
  필수로 포함한다. `(store_version, snap_date)`만으로는 동일 날짜 재적재
  세대를 구분할 수 없어 stale 번들 재사용 위험이 있기 때문이다.
- 동반 파일 계약: 보고서 번들은 `metrics.json`·`findings.jsonl`·`report.md`,
  Lean 번들은 `laws.jsonl`·`edges.jsonl`·`norms.jsonl`·`conflicts.jsonl`·
  `KLawStoreExport.lean`을 필수로 포함하고 각 `(bytes, sha256)`를 기록한다.
  동반 JSONL 레코드 타입(`LeanLawInput`·`LeanArtInput`·`LeanEdgeInput` 등)도
  본 계약에 포함한다. 소비자는 사용 전 전 파일 해시를 대조한다(`INV-07`).
- 마커 분리: `bundle_manifest.json`과 `lean_export_manifest.json`은 서로
  교차 덮어쓰기를 허용하지 않는다. 교체는 스테이징 후 원자 전환한다.
- 카운트 불변식: `laws_count`는 그래프 법령 수이며
  `active + superseded`와 같을 필요가 없다. `laws_by_kind` 합 =
  `active_laws_count`, 등급·종류별 충돌 합 = `conflicts_count`,
  `inline_lean_conflicts_count = min(conflicts_count, 512)`.
  빈 스토어·빈 `files`는 거부한다(`INV-03`). `snap_date`는 달력 유효
  `YYYY-MM-DD`만 허용한다.

## 3. 호환성·마이그레이션

- 가산 변경이다. 생산자(`klaw-store`)는 `source_manifest_sha256` 필드를
  추가 방출하도록 동기화하고, 그 전까지 기존 산출물은 본 계약
  미준수로 취급한다(침묵 오독 금지).
- 동기화 순서: spec SemVer 태그 반영 후 `ingest → parser → verify →
  store → web`. 롤백은 본 모듈·스키마·벡터 제거로 가능하다.

## 4. 검증

- `INV-10` 양성·음성 대조 테스트와 골든 벡터 `validate()` 왕복,
  `bash scripts/check.sh` 전 게이트.
- 불변식 매핑: `INV-01,02,03,04,06,07,08,10`.

- JSON 객체 중복 키는 last-wins로 접지 말고 파싱 단계에서 거부한다.
  `serde_json::from_str`로 이 타입들에 바로 파싱하면 맵 필드(`files`·카운트
  맵)의 중복 키가 last-wins로 접히므로 그 자체로는 계약을 만족하지 않으며,
  모든 객체 수준에서 중복 키를 거부하는 엄격 파서를 거쳐야 한다. 카운트 맵
  키는 공백·제어문자 없는 비어 있지 않은 라벨이고 `conflicts_by_grade` 키는
  `A|B|C|M|Abstained`만 허용한다.

- edges/norms/conflicts/cases 0건은 빈 슬라이스에서 정당하다(계약 문서와
  동일 열거). laws/arts는 양수 강제. 가변 JSONL 동반 파일
  (findings/edges/norms/conflicts)은 빈 슬라이스에서 0바이트 +
  빈 파일 SHA-256(`EMPTY_FILE_SHA256`)으로 기록하며, `(bytes == 0) ==
  (sha256 == EMPTY_FILE_SHA256)` 동치는 양방향이고 Lean export에서는
  파일별 `(bytes == 0) == (count == 0)`도 강제한다. 항상 비어 있지 않은
  동반 파일(metrics.json·report.md·laws.jsonl·KLawStoreExport.lean)은
  `bytes > 0` 필수다. 엣지 엔드포인트 식별자는 법령 식별자와 같은 토큰
  형상(단독 `.`·`..` 차단)을 쓰고 `src_art_jo`/`dst_art_jo > 0`이다.

- 소비자는 번들 봉투와 metrics.json 봉투 일치를 확인하고 동반 JSONL 레코드·조문 합계를 재계수해 매니페스트 카운트와 대조한다. ext_sentinels_count는 외부 인용 센티넬 수로 edges_count를 넘지 않는다.

- 간선 jo==0은 법령 단위 인용이다. 외부 간선 dst_law는 표시명, 내부 간선은 식별자 토큰이다. 카운트 관계에 arts>=laws/active, ext_sentinels<=edges 포함.
