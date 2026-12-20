# RFC-0002: 증분 의미 캐시 2축 `_meta`·폴백 표식(`norm`/`kb_term`) 및 머클 `_manifest.jsonl` 계약

- **상태**: Draft (Human Exclusive Gate 승인 대기)
- **연결 이슈**: `klaw-lean4/klaw-spec#9` (상위 에픽: `klaw-lean4/klaw-lean4#1015`)
- **미션 트랙**: `M0` (불변 명세·신뢰성)
- **적용 분류**: `v1.x` 가산(Additive) 계약 모듈 (`sem_cache`)

## 1. 문제 배경 및 변경 동기

1. **폴백 규칙 수정 시 전수 재파싱 병목 (`klaw-verify#37` / PR `#43`)**:
   `ksem-front`에서 `norm_rules.json`과 `kb_term_rules.json`은 1차 구문 분석이 실패(`!ok`)했을 때만 호출되는 폴백 계층이다. 따라서 1차 파싱에 직접 성공하고 폴백 표식(`"norm"`, `"kb_term"`, 보조 표식 `"via_fallback"`/`"kb_rule"`/`"rescued"`)이 없는 조문(부류 A, 전체의 약 98% 이상)은 폴백 규칙표(`rules_ver`)만 바뀌었을 때 결과가 수학적으로 불변이다. 이를 안전하게 재사용하려면 생산자(`ksem-front`)와 소비자(`klaw-sem`) 사이의 폴백 표식 필드와 `sem/<law_id>.jsonl` 1행 `_meta` 봉투 계약을 단일 스키마(`INV-01`)로 고정해야 한다.
2. **3만 개 `sem/*.jsonl` 이중 스캔 병목 (`klaw-verify#35` / PR `#41`, `klaw-store#18` / PR `#20`, `klaw-lean4#1018` / PR `#1021`)**:
   `klaw-store` 적재 단계가 입력 지문을 계산하기 위해 매번 수만 개 파일을 다시 열지 않도록, `klaw-sem`(및 `klaw-tools migrate-cache`)이 정렬된 도메인 분리 머클 매니페스트(`sem/_manifest.jsonl`, `shards/_manifest.jsonl`)를 원자적으로 기록하고 `klaw-store`가 디스크 집합·크기 대조 후 O(1)로 검증하는 교차 저장소 계약을 고정한다.

## 2. 계약 명세 및 스키마 Diff (변경 전·후 비교)

### 2.1 `ksem-front` 생산자 폴백 표식 계약
- 1차 파싱 직접 성공 행: `"ok": true` 이며 `"norm"`, `"kb_term"` 키가 없거나 빈 배열(`[]`).
- 폴백 구제 성공 행(부류 C): `"ok": true` 이며 비어 있지 않은 `"norm": [...]` 또는 `"kb_term": [...]` 배열, 또는 truthy 보조 표식 `"via_fallback"`/`"kb_rule"`/`"rescued"`를 포함(비배열 비-null 값은 보수적으로 폴백 의존으로 간주). 부류 A 행에는 어느 표식도 나타나면 안 된다.
- 봉인 해시 프리이미지: `"klaw-art-used-rules-v1\n"` 뒤에 정렬·중복 제거한 `"norm:<label>\n"`/`"kb_term:<label>\n"`/`"kb_rule:<label>\n"` 줄을 이어 해시하고 `sha256:<앞 16 hex>`로 표기한다. `"none"`은 부류 A와 동치, `"unsealed"`는 비-A 미봉인, 봉인 해시는 폴백 적중을 함의한다.
- 미해결 실패 행(부류 B): `"ok": false` 또는 명시적 `"ok": true` 누락.

### 2.2 `sem/<law_id>.jsonl` 1행 `_meta` 헤더 확장 (가산·하위 호환)
- **기존(v1.0)**:
  - `version`: 단일 16자리 hex (`"<code_ver>"`)
  - `arts` 원소: 6-튜플 `[pos, code, csig, ssig, future, n_rows]`
- **확장(v1.x `SemMetaHeader`)**:
  - `version`: 활성 규칙 바이트 존재 시 `"<code_ver>::<rules_ver>"` (빈 축 `"::r"`·`"c::"` 및 다중 `"::"` 금지)
  - `code_ver`, `rules_ver` (선택 필드): 둘 다 있거나 둘 다 없어야 하며, 존재할 경우 2축 `version`의 각 축(16자리 소문자 hex)과 1:1 일치 필수. 단일 축·빈 축·비-hex 축은 거부한다.
  - `has_future` (선택 필드): 시행예정 조문 포함 시 `true`로만 방출한다. 구 표기 `volatile`은 계약에 없으며 `deny_unknown_fields`로 거부한다.
  - `sha256`은 64자리 소문자 hex, `arts.pos`는 엄격 증가, `rows > 0`이면 `arts` 비어 있음 금지(`INV-03`), 1행 `_meta`는 64 KiB(`MAX_META_FIRST_LINE_BYTES`) 상한.
  - `arts` 원소: 8-튜플 `[pos, code, csig, ssig, future, n_rows, art_dep_flags, art_used_rules_hash]`
    - `art_dep_flags`: `0` (`ART_DEP_CLASS_A`), `1` (`ART_DEP_FALLBACK_HIT`), `2` (`ART_DEP_HAS_FAIL`), 또는 비트합 `3`
    - `art_used_rules_hash`: `"none"` (검증된 부류 A 전용 봉인), `"sha256:<16 lowercase hex>"`, 또는 `"unsealed"`
  - **행 수 보존(`INV-02`)**: `arts`가 비어 있지 않을 때 `sum(n_rows) == rows` 불변.

### 2.3 `sem/_manifest.jsonl` 및 `shards/_manifest.jsonl` 도메인 분리 머클 계약
- `_` 접두 메타 파일(`_manifest.jsonl` 등)은 열거 대상에서 제외하며, `shards/`는 `norm-`, `qty-`, `def-`, `dl-` 접두 `.jsonl` 파일만 허용한다(`INV-05`).
- 본문 행은 각각 `law_id` / `shard_file` 사전순 엄격 오름차순으로 정렬한다(`INV-06`). 식별자에 공백·제어문자·`/`·`..`가 있으면 머클 프리이미지 위조로 보고 거부하고, `byte_len > 0`을 강제한다. 푸터는 도메인 태그 레코드(`sem_manifest_footer`/`shard_manifest_footer`)로 구분하며 루트는 행에서 재계산해 대조한다.
- 마지막 줄 푸터(`MerkleManifestFooter`)는 `{"_merkle_root": "<64hex>", "count": N, "total_rows": R, "total_bytes": B}` 형식이며, 도메인 분리 헤더(`"klaw-sem-manifest-v1\n"` 또는 `"klaw-shards-manifest-v1\n"`) 뒤에 각 행의 `"<id_or_file>\t<sha256>\t<rows>\t<byte_len>\n"`을 순서대로 해시한다.

## 3. 하위 호환성, 침묵 오독 금지 및 롤백 계획

- **구버전 6-튜플 하위 호환(`SemArticleTuple::LegacySix`)**: 동일 `version`에서는 기존과 동일하게 `Exact`/`Partial` 재사용을 허용하되, `rules_ver`가 변경된 경우 의존성 플래그가 없는 6-튜플이나 미봉인(`""`, `"unsealed"`) 슬라이스는 절대 부류 A로 침묵 오독하지 않고 전량 재파싱(`Miss`)한다.
- **매니페스트 폴백 및 진단**: `_manifest.jsonl`이 없거나 푸터·머클 루트·디스크 파일 집합 대조에 실패하면 침묵 오독 없이 stderr 경고를 출력하고 전수 파일 SHA-256 해싱으로 안전 폴백한다. 소비자는 파일 집합뿐 아니라 각 파일의 디스크 `stat` 길이가 매니페스트 `byte_len`과 일치하는지 반드시 대조해야 하며, 매니페스트 미갱신 상태로 개별 파일만 바뀐 경우의 stale 루트 재사용을 금지한다(`INV-07`). 하위 저장소 동기화 시 이 대조를 함께 구현한다.
- **규칙 스냅샷 와이어 포맷**: `sem/_rules_snap_<rules_ver>.json`은 `{schema: 2, rules_ver, content_sha256, norm_json, kb_json}`이며, 16-hex `rules_ver`에서는 `norm_json`이 null이고 `kb_json` 해시가 `rules_ver`로 되돌아와야 한다.
- **릴리스·동기화 순서**: 본 계약은 spec SemVer 태그에 반영한 뒤 `ingest → parser → verify → store → web` 순으로 하위 저장소를 동기화한다. 구버전 소비자는 미지 필드를 침묵 오독하지 않고 명시적 버전 오류로 거부한다.
- **롤백**: `sem/_manifest.jsonl`·`shards/_manifest.jsonl` 삭제 및 `klaw-verify#43` revert 시 구버전 소비자와 100% 호환된다.

## 4. `INV-10` 양성·음성 대조 검증

- `crates/klaw-spec/src/sem_cache.rs` 단위 테스트(양성·음성 대조, 골든 벡터 `validate()` + 머클 루트 재계산) 및 [sem_cache.schema.json](../../schemas/v1/sem_cache.schema.json) · [sem_cache.jsonl](../../vectors/v1/sem_cache.jsonl) 왕복 검증으로 스키마 0-드리프트를 강제한다.
- 불변식 매핑: `INV-01,02,03,04,05,06,07,09,10`.
