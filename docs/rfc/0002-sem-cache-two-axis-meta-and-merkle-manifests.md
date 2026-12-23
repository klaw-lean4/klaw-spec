# RFC-0002: 증분 의미 캐시 2축 `_meta`·폴백 표식(`norm`/`kb_term`) 및 머클 `_manifest.jsonl` 계약

- **상태**: Draft (Human Exclusive Gate 승인 대기)
- **연결 이슈**: `klaw-lean4/klaw-spec#9` (상위 에픽: `klaw-lean4/klaw-lean4#1015`)
- **미션 트랙**: `M0` (불변 명세·신뢰성)
- **적용 분류**: 파괴적(Breaking) 계약 변경 (`sem_cache`). `sem_cache`는 spec 태그 `v0.1.1`에 단일 `manifest_footer` 레코드 종류로 출하됐고, 본 개정은 이를 도메인 태그 `sem_manifest_footer`/`shard_manifest_footer`로 분리하며 `validate()`를 강화하므로, 본 개정을 담은 다음 spec 릴리스는 pre-1.0 파괴적 상향(`0.2.0`)이어야 한다. 가산(Additive) 변경이 아니다

## 1. 문제 배경 및 변경 동기

1. **폴백 규칙 수정 시 전수 재파싱 병목 (`klaw-verify#37` / PR `#43`)**:
   `ksem-front`에서 `norm_rules.json`과 `kb_term_rules.json`은 1차 구문 분석이 실패(`!ok`)했을 때만 호출되는 폴백 계층이다. 따라서 1차 파싱에 직접 성공하고 폴백 표식(`"norm"`, `"kb_term"`, 보조 표식 `"via_fallback"`/`"kb_rule"`/`"rescued"`)이 없는 조문(부류 A, 전체의 약 98% 이상)은 폴백 규칙표(`rules_ver`)만 바뀌었을 때 결과가 수학적으로 불변이다. 이를 안전하게 재사용하려면 생산자(`ksem-front`)와 소비자(`klaw-sem`) 사이의 폴백 표식 필드와 `sem/<law_id>.jsonl` 1행 `_meta` 봉투 계약을 단일 스키마(`INV-01`)로 고정해야 한다.
2. **3만 개 `sem/*.jsonl` 이중 스캔 병목 (`klaw-verify#35` / PR `#41`, `klaw-store#18` / PR `#20`, `klaw-lean4#1018` / PR `#1021`)**:
   `klaw-store` 적재 단계가 입력 지문을 계산하기 위해 매번 수만 개 파일을 다시 열지 않도록, `klaw-sem`(및 `klaw-tools migrate-cache`)이 정렬된 도메인 분리 머클 매니페스트(`sem/_manifest.jsonl`, `shards/_manifest.jsonl`)를 원자적으로 기록하고 `klaw-store`가 디스크 집합·크기 대조 후 O(1)로 검증하는 교차 저장소 계약을 고정한다.

## 2. 계약 명세 및 스키마 Diff (변경 전·후 비교)

### 2.1 `ksem-front` 생산자 폴백 표식 계약
- 1차 파싱 직접 성공 행: `"ok": true` 이며 `"norm"`, `"kb_term"` 키가 없거나 빈 배열(`[]`).
- 폴백 구제 성공 행(부류 C): `"ok": true` 이며 비어 있지 않은 `"norm": [...]` 또는 `"kb_term": [...]` 배열, 또는 truthy 보조 표식 `"via_fallback"`/`"kb_rule"`/`"rescued"`를 포함(비배열 비-null 값은 보수적으로 폴백 의존으로 간주). 부류 A 행에는 어느 표식도 나타나면 안 된다.
- 봉인 해시 프리이미지: `"klaw-art-used-rules-v1\n"` 뒤에 정렬·중복 제거한 `"norm:<label>\n"`/`"kb_term:<label>\n"`/`"kb_rule:<label>\n"` 줄을 이어 해시하고 `sha256:<앞 16 hex>`로 표기한다. `"none"`은 부류 A(`art_dep_flags == 0`)와 동치, `"unsealed"`는 비-A 미봉인, 봉인 해시는 실패 행 없는 폴백 적중(`art_dep_flags == 1`)과 정확히 동치이며, `!ok` 행이 섞인 조문(플래그 3)은 `unsealed`여야 하고 `validate()`가 그 외 플래그와 짝지은 봉인을 거부한다. `compute_art_used_rules_hash(rows, dep_flags)`는 행에서 플래그를 재도출해 불일치 쌍을 `unsealed`로 강등한다. 프리이미지에 단사적으로 포착할 수 없는 의존(제어문자·비문자열 라벨, 비배열 마커, truthy 비문자열 `kb_rule`, 라벨 없는 `via_fallback`/`rescued`)은 충돌 봉인 대신 `unsealed`로 강등해 보수적 재파싱을 강제한다.
- 생산자는 비정상 수치 표식(언더플로 등)을 방출하지 않는다.
- 미해결 실패 행(부류 B): `"ok": false` 또는 명시적 `"ok": true` 누락.
- **중복 JSON 키 거부 의무(`INV-01/05`)**: 생산자 행을 분류·봉인하기 전, `_meta` 헤더, 매니페스트 행·푸터, `RulesSnapshot` 레코드와 그 중첩 본문(`norm_json`/`kb_json`)을 소비하기 전에 모든 객체 수준에서 중복 키를 엄격히 거부하는 파서로 파싱해야 한다(last-wins 금지). 평범한 `serde_json`의 `Value` 파싱은 이 의무를 만족하지 못한다: `{"ok":false,"ok":true}`나 `{"ok":true,"norm":["x"],"norm":[]}`가 last-wins로 접혀 실패·폴백 의존 행이 부류 A로 분류·봉인돼 `rules_ver` 변경 뒤 stale 재사용될 수 있다. 구조체 타입 헤더는 serde derive가 중복 필드를 거부하지만 생산자 행은 무타입 `Value`이므로 분류·봉인에 공급하는 파서가 의무를 이행해야 한다. 단 `RulesSnapshot` 본문은 원문 문자열이 `validate()`에 도달하므로, `validate()` 자체가 모든 객체 수준(중첩 객체·배열 포함)에서 중복 키를 거부하는 엄격 파서로 본문을 파싱해 `content_sha256`를 재계산한 중복 키 본문도 거부한다.

### 2.2 `sem/<law_id>.jsonl` 1행 `_meta` 헤더 확장 (릴리스 분류는 3절의 파괴적 변경)
- **기존(v1.0)**:
  - `version`: 단일 16자리 hex (`"<code_ver>"`)
  - `arts` 원소: 6-튜플 `[pos, code, csig, ssig, future, n_rows]`
- **확장(v1.x `SemMetaHeader`)**:
  - `version`: 활성 규칙 바이트 존재 시 `"<code_ver>::<rules_ver>"` (빈 축 `"::r"`·`"c::"` 및 다중 `"::"` 금지)
  - `code_ver`, `rules_ver` (선택 필드): 둘 다 있거나 둘 다 없어야 하며, 존재할 경우 2축 `version`의 각 축(16자리 소문자 hex)과 1:1 일치 필수. 단일 축·빈 축·비-hex 축은 거부한다.
  - `has_future` (선택 필드): 시행예정 조문 포함 시에만 `true`로 존재한다(iff). `validate()`가 6·8튜플 모두 `arts.future`와 양방향 교차 검증한다. 구 표기 `volatile`은 계약에 없으며 `deny_unknown_fields`로 거부한다.
  - `sha256`은 64자리 소문자 hex, `arts.pos`는 엄격 증가(불투명 오프셋, 간격 허용), `rows > 0`·조문별 `n_rows > 0`·`arts` 비어 있음 금지(`INV-03`), 8튜플은 2축 `version` 필수, 1행 `_meta`는 64 KiB(`MAX_META_FIRST_LINE_BYTES`) 상한(초과 시 소비자 거부+전량 재파싱, 절단 재사용 금지).
  - `arts` 원소: 8-튜플 `[pos, code, csig, ssig, future, n_rows, art_dep_flags, art_used_rules_hash]`
    - `art_dep_flags`: `0` (`ART_DEP_CLASS_A`), `1` (`ART_DEP_FALLBACK_HIT`), `2` (`ART_DEP_HAS_FAIL`), 또는 비트합 `3`
    - `art_used_rules_hash`: `"none"` (검증된 부류 A 전용 봉인), `"sha256:<16 lowercase hex>"`, 또는 `"unsealed"`
  - **행 수 보존(`INV-02`)**: `arts`가 비어 있지 않을 때 `sum(n_rows) == rows` 불변.

### 2.3 `sem/_manifest.jsonl` 및 `shards/_manifest.jsonl` 도메인 분리 머클 계약
- `_` 접두 메타 파일(`_manifest.jsonl` 등)은 열거 대상에서 제외하며, `shards/`는 `norm-`, `qty-`, `def-`, `dl-` 접두 `.jsonl` 파일만 허용한다(`INV-05`).
- 본문 행은 각각 `law_id` / `shard_file` 사전순 엄격 오름차순으로 정렬한다(`INV-06`). 식별자는 모든 소비자 플랫폼에서 경로 컴포넌트로 그대로 쓸 수 있는 안전한 파일명 토큰이어야 한다: 공백·제어문자·`/`·`\`·`:`·`*`·`?`·`"`·`<`·`>`·`|`·단독 `.`·`..` 부분문자열·선행/후행 `.`·Windows 예약 장치 스템(`CON`/`PRN`/`AUX`/`NUL`/`COM1`~`COM9`/`LPT1`~`LPT9`/`COM¹`~`COM³`/`LPT¹`~`LPT³`/`CONIN$`/`CONOUT$`, 대소문자 무관·확장자 유무 무관)이 있거나 238바이트(`MAX_SAFE_FILE_NAME_TOKEN_BYTES`, 파생 파일명이 255바이트 컴포넌트 상한 안에 들도록)를 넘으면 머클 프리이미지 위조/경로 이탈/플랫폼 예약명으로 보고 거부하고, `byte_len > 0`·행별 `rows > 0`·푸터 `count/total_rows/total_bytes > 0` 및 `count <= total_rows`·`count <= total_bytes`(행마다 `rows >= 1`·`byte_len >= 1`)를 강제한다. `RulesSnapshot.rules_ver`도 디스크 파일명(`sem/_rules_snap_<rules_ver>.json`)을 이루므로 같은 파일명 토큰 규칙을 따른다. 푸터는 도메인 태그 레코드(`sem_manifest_footer`/`shard_manifest_footer`)로 구분하며 루트는 행에서 재계산해 대조한다.
- 마지막 줄 푸터(`MerkleManifestFooter`)는 `{"_merkle_root": "<64hex>", "count": N, "total_rows": R, "total_bytes": B}` 형식이며, 도메인 분리 헤더(`"klaw-sem-manifest-v1\n"` 또는 `"klaw-shards-manifest-v1\n"`) 뒤에 각 행의 `"<id_or_file>\t<sha256>\t<rows>\t<byte_len>\n"`을 순서대로 해시한다.

## 3. 하위 호환성, 침묵 오독 금지 및 롤백 계획

- **구버전 6-튜플 하위 호환(`SemArticleTuple::LegacySix`)**: 동일 `version`에서는 기존과 동일하게 `Exact`/`Partial` 재사용을 허용하되, `rules_ver`가 변경된 경우 의존성 플래그가 없는 6-튜플이나 미봉인(`""`, `"unsealed"`) 슬라이스는 절대 부류 A로 침묵 오독하지 않고 전량 재파싱(`Miss`)한다.
- **매니페스트 폴백 및 진단**: `_manifest.jsonl`이 없거나 푸터·머클 루트·디스크 파일 집합 대조에 실패하면 침묵 오독 없이 stderr 경고를 출력하고 전수 파일 SHA-256 해싱으로 안전 폴백한다. 소비자는 파일 집합뿐 아니라 각 파일의 디스크 `stat` 길이가 매니페스트 `byte_len`과 일치하는지 반드시 대조해야 하며, 매니페스트 미갱신 상태로 개별 파일만 바뀐 경우의 stale 루트 재사용을 금지한다(`INV-07`). 하위 저장소 동기화 시 이 대조를 함께 구현한다.
- **규칙 스냅샷 와이어 포맷**: `sem/_rules_snap_<rules_ver>.json`은 정규 타입 `RulesSnapshot`(`rules_snapshot` 레코드) `{schema: 2, rules_ver, content_sha256, norm_json, kb_json}`이며 골든 벡터에 등록한다. `content_sha256`은 길이 접두 프리이미지 `klaw-rules-snap-v2\0` ‖ u32le(len(rules_ver)) ‖ rules_ver ‖ (0x00 | 0x01 ‖ u64le(len(norm_json)) ‖ norm_json) ‖ (0x00 | 0x01 ‖ u64le(len(kb_json)) ‖ kb_json)의 소문자 hex SHA-256이다(0x00은 null). 최소 하나의 유효 JSON 규칙 본문이 필수이고, 16-hex `rules_ver`에서는 `norm_json`이 null이며 `sha256(":kb-term:" ‖ kb_json)` 앞 16 hex가 `rules_ver`로 되돌아와야 한다. 비-16hex는 레거시 토큰 형상으로, 본문+`content_sha256` 귀속은 동일하게 강제한다. 의미 검증의 규범은 Rust `validate()`이다. 생성 JSON Schema(Draft-07)는 구조 투영이지만, `_meta` `const: true`, `rules_snapshot.schema` `const: 2`, `has_future` `true`|`null`, `art_dep_flags` 0~3 상한과 5개 허용 플래그/봉인 쌍(`0`/`none`, `1`/`unsealed`, `1`/`sha256:<16 hex>`, `2`/`unsealed`, `3`/`unsealed`), 해시·버전 패턴(`sha256`·`sem_sha256`·샤드 `sha256`·`_merkle_root`·`content_sha256` 64 소문자 hex, `version`·`code_ver`·`rules_ver` 16 소문자 hex 축, 봉인 토큰 패턴), `rows`/`n_rows`/`byte_len`/푸터 최솟값 1·`minLength`/`minItems` 1은 스키마도 강제한다. 다만 교차 필드·값 재계산 의무(`rows == sum(n_rows)`, `pos` 엄격 증가, `has_future`↔`arts.future` 양방향, `code_ver`/`rules_ver`와 `version` 축 일치, 안전 파일명 토큰, `content_sha256`·`kb_json` 해시 귀속, 머클 루트 재계산, 중복 키 거부)는 여전히 `validate()`가 규범이며 스키마만으로는 보장되지 않는다.
- **릴리스·동기화 순서**: 본 개정은 가산 변경이 아니라 파괴적 변경이다. `v0.1.1`의 단일 `manifest_footer`를 도메인 태그 푸터로 분리하고 `validate()`를 강화하므로 다음 spec 릴리스는 pre-1.0 파괴적 상향(`0.2.0`)으로 내고, 그 뒤 `ingest → parser → verify → store → web` 순으로 하위 저장소를 동기화한다. 구버전 소비자는 새 레코드 종류를 침묵 오독하지 않고 명시적 버전 오류로 거부해야 하며, 출하된 schema_id의 의미를 바꿔 재사용하지 않는다.
- **롤백**: 구버전 소비자와 투명하게 호환되지 않는다. 구버전 소비자는 도메인 태그 푸터를 읽을 수 없으므로, 롤백은 생산자·소비자를 함께 revert하고 매니페스트를 재생성하거나 전량 재파싱으로 폴백해야 한다. 매니페스트 파일만 삭제하는 것으로는 호환이 복원되지 않는다.

## 4. `INV-10` 양성·음성 대조 검증

- `crates/klaw-spec/src/sem_cache.rs` 단위 테스트(양성·음성 대조, 스키마 강도·플래그/봉인 쌍 대조, 골든 벡터 `validate()` + 머클 루트 재계산) 및 [sem_cache.schema.json](../../schemas/v1/sem_cache.schema.json) · [sem_cache.jsonl](../../vectors/v1/sem_cache.jsonl) 왕복 검증으로 스키마 0-드리프트를 강제한다. 골든 벡터 `sem_cache.jsonl`은 8-tuple 정상(Class-A `none`·폴백 봉인 `sha256:…`) 외에 레거시 6-튜플 헤더와 실패/미봉인 8-튜플(`art_dep_flags` 2·3 + `unsealed`) 케이스 및 그 의미 검증 음성 대조를 포함한다.
- 불변식 매핑: `INV-01,02,03,04,05,06,07,09,10`.

