# sem_cache contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/sem_cache.schema.json`
> (Draft-07), positive vectors `vectors/v2/sem_cache.jsonl`, negative
> single-fault vectors `vectors/v2/sem_cache.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `sem_cache`

- **Rust types**: `klaw_spec::sem_cache::{SemCacheContractRecord, SemMetaHeader, SemArticleTuple, SemManifestEntry, ShardManifestEntry, MerkleManifestFooter, RulesSnapshot}`
- **RFC**: [0002-sem-cache-two-axis-meta-and-merkle-manifests.md](../../docs/rfc/0002-sem-cache-two-axis-meta-and-merkle-manifests.md)
- **JSON Schema**: [sem_cache.schema.json](../../schemas/v2/sem_cache.schema.json)
- **Test Vector**: [sem_cache.jsonl](../../vectors/v2/sem_cache.jsonl)

Defines the incremental semantic cache header (`sem/<law_id>.jsonl`
line-1 `_meta`, at most `MAX_META_FIRST_LINE_BYTES` = 64 KiB) with two-axis
`code_ver::rules_ver` (each axis 16 lowercase hex; `code_ver`/`rules_ver` appear
together or not at all; 8-tuple `arts` require the two-axis form), optional
`has_future: true` (the legacy spelling `volatile` is rejected), 8-tuple `arts`
dependency flags/seals with strictly increasing `pos`, and producer fallback
markers. `has_future` is present-and-true **iff** some `arts` entry (6- or
8-tuple) has `future=true`; `validate()` cross-checks both directions, so a
consumer may trust the header flag for volatility invalidation. `rows > 0`,
every art has `n_rows > 0`, and `sum(n_rows) == rows`. `pos` is an opaque
strictly-increasing slice offset: gaps are allowed and consumers must not
infer article count or row offsets from it. Fallback dependence is marked
by non-empty `norm`/`kb_term` arrays or truthy auxiliary markers
`via_fallback`/`kb_rule`/`rescued`; none of these may appear on Class-A rows.
The `art_used_rules_hash` seal preimage is `klaw-art-used-rules-v1\n` followed
by sorted de-duplicated `norm:`/`kb_term:`/`kb_rule:` label lines; `none` is
exactly Class-A (`art_dep_flags == 0`), `unsealed` is non-Class-A without a
seal, and a sealed hash is exactly a fallback hit with no failed row
(`art_dep_flags == 1`); a mixed article containing a `!ok` row
(`art_dep_flags == 3`) must be `unsealed`, and `validate()` rejects a seal
paired with any other flags. `compute_art_used_rules_hash(rows, dep_flags)`
re-derives the flags from `rows` and demotes any inconsistent
`(rows, dep_flags)` pair to `unsealed`. Dependence the label preimage cannot capture
injectively (control-character or non-string labels, non-array markers,
truthy non-string `kb_rule`, label-less `via_fallback`/`rescued` markers)
demotes the seal to `unsealed` (conservative re-parse), never a colliding seal. Producers must not emit subnormal-underflow numeric auxiliary markers
(e.g. `via_fallback: 1e-999`, which parses to `0.0` and would classify
Class-A); auxiliary markers are bool/string in practice, and a numeric
marker that underflows to zero is a producer prohibition, not a Class-A
signal.

**Release classification: breaking, not additive.** `sem_cache` shipped in
spec tag `v0.1.1` with a single `manifest_footer` record kind. This revision
splits it into the domain-tagged `sem_manifest_footer`/`shard_manifest_footer`
kinds and tightens `validate()` (seal/flag pair contract, snapshot shapes,
file-name tokens, footer totals), so the next spec release carrying it must
be a pre-1.0 breaking bump (`0.2.0`), followed by the sync order
ingest → parser → verify → store → web. Consumers built against `v0.1.1`
must reject the new record kinds with an explicit version error, never
silently misread them; no released schema_id is reused with a changed
meaning. Rollback is likewise not transparently compatible: reverting
requires reverting producers and consumers together and regenerating the
manifests (or falling back to full re-parse), because old consumers cannot
read the domain-tagged footers.

Also defines the domain-separated Merkle directory manifests
(`sem/_manifest.jsonl`, `shards/_manifest.jsonl`): ids/file names are safe
file-name tokens usable verbatim as one path component on every consumer
platform — they must not contain whitespace, control characters,
`/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`, `.` (as a whole id), or `..`,
must not start or end with `.`, must not be a Windows reserved device stem
(`CON`/`PRN`/`AUX`/`NUL`/`COM1`-`COM9`/`LPT1`-`LPT9`/`COM¹`-`COM³`/
`LPT¹`-`LPT³`/`CONIN$`/`CONOUT$`, case-insensitive, with or without an
extension), and must be at most
`MAX_SAFE_FILE_NAME_TOKEN_BYTES` (238) bytes so every derived name
(`sem/<law_id>.jsonl`, `sem/_rules_snap_<rules_ver>.json`) stays within the
255-byte path-component limit (Merkle preimage injection / path traversal /
platform-reserved names),
`byte_len > 0`, footer `count`/`total_rows`/`total_bytes > 0` with
`count <= total_rows` and `count <= total_bytes` (every entry carries
`rows >= 1` and `byte_len >= 1`), and footers are domain-tagged record
kinds (`sem_manifest_footer` / `shard_manifest_footer`) whose roots must
recompute from the rows. Consumers must verify the on-disk file set **and**
each file's `stat` length against `byte_len` before trusting a manifest root;
any mismatch falls back to full hashing with a diagnostic, never silent reuse.

The rules snapshot wire format `sem/_rules_snap_<rules_ver>.json` is the
canonical `RulesSnapshot` record (`rules_snapshot` record kind)
`{schema: 2, rules_ver, content_sha256, norm_json, kb_json}`
(`RULES_SNAPSHOT_SCHEMA`), validated by `RulesSnapshot::validate()`.
`content_sha256` is the lowercase hex SHA-256 of the length-prefixed preimage
`klaw-rules-snap-v2\0` ‖ u32le(len(rules_ver)) ‖ rules_ver ‖
(0x00 | 0x01 ‖ u64le(len(norm_json)) ‖ norm_json) ‖
(0x00 | 0x01 ‖ u64le(len(kb_json)) ‖ kb_json), where 0x00 marks a null part.
For 16-hex `rules_ver`, `norm_json` must be null and `kb_json` must hash back
to `rules_ver` (`sha256(":kb-term:" ‖ kb_json)` first 16 hex).

Semantic validation is normative in the Rust `validate()` methods; the
generated JSON Schema is a structural projection that mirrors the per-field
constraints Draft-07 can express. The schema pins `_meta` to `const: true`,
`rules_snapshot.schema` to `const: 2`, and `has_future` to `true`-or-`null`;
constrains `art_dep_flags` to `0..=3` (`maximum: 3`) and the flag/seal pair
to the five valid combinations (`0`/`none`, `1`/`unsealed`,
`1`/`sha256:<16 lowercase hex>`, `2`/`unsealed`, `3`/`unsealed`); applies
patterns to the hashes and version tokens (`sha256`, `sem_sha256`, shard
`sha256`, `_merkle_root`, `content_sha256` as 64 lowercase hex; `version` as
`^[0-9a-f]{16}(::[0-9a-f]{16})?$`; `code_ver`/`rules_ver` as
`^[0-9a-f]{16}$`; the seal token pattern
`^(none|unsealed|sha256:[0-9a-f]{16})$`); and sets `minimum: 1` on `rows`,
`n_rows`, `byte_len`, and footer totals plus `minLength: 1` / `minItems: 1`
on token and required `arts` fields. Cross-field and value-recompute obligations
remain semantic-only in `validate()`: `rows == sum(n_rows)`, strictly
increasing `pos`, `has_future` present-and-true iff some slice has
`future: true`, `code_ver`/`rules_ver` matching the `version` axes, safe
file-name token rules, `content_sha256`/`kb_json` hash binding, Merkle root
recomputation, and duplicate-key rejection. Schema-only consumers must not
treat schema acceptance as contract conformance.
A first `_meta` line exceeding `MAX_META_FIRST_LINE_BYTES` (64 KiB) is a
producer prohibition: consumers reject the header and fall back to full
re-parse with a diagnostic, never truncate-and-reuse. Manifest ids containing
the substring `..` are rejected wholesale (traversal class); producer ids are
numeric/file tokens that never contain it, so this is not a shape restriction
on legitimate ids. A non-16-hex `rules_ver` snapshot is the legacy token
form: it must still carry at least one non-empty JSON-object rules body bound by
`content_sha256` (null/scalar/empty bodies are rejected, INV-03; a 16-char hex
`rules_ver` must be lowercase, uppercase/mixed-case is rejected); the 16-hex form additionally requires `norm_json: null`
and the `kb_json` hash binding above. `rules_ver` is a safe file-name token
under the same character rules as manifest ids, since it names
`sem/_rules_snap_<rules_ver>.json` on disk.

Consumers and producers must reject duplicate JSON object keys when parsing
anything in this contract (no last-wins): producer rows before
`classify_producer_rows_dep_flags`/`compute_art_used_rules_hash`, the
`_meta` header, manifest rows and footers, and the `RulesSnapshot` record
including its nested `norm_json`/`kb_json` bodies, with strict duplicate
detection at every object level. Plain `serde_json` parsing into
`serde_json::Value` does **not** satisfy this rule: `{"ok":false,"ok":true}`
and `{"ok":true,"norm":["x"],"norm":[]}` collapse last-wins and would
classify a failed or fallback-dependent row as Class-A, sealing it for stale
reuse across a `rules_ver` change (INV-01/05). Struct-typed headers reject
duplicate fields via serde derive, but producer rows are untyped `Value`s,
so the obligation must be discharged by the parser feeding classification
and sealing. `RulesSnapshot` bodies are the exception that proves the
rule: the raw `norm_json`/`kb_json` strings reach `RulesSnapshot::
validate()`, so `validate()` itself parses them with a strict
duplicate-key-rejecting parser (every object level, including nested
objects and arrays) and rejects duplicate keys even when
`content_sha256` is recomputed over the duplicate-key body.
