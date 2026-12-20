# Contract v1: `sem_cache`

- **Rust types**: `klaw_spec::sem_cache::{SemCacheContractRecord, SemMetaHeader, SemArticleTuple, SemManifestEntry, ShardManifestEntry, MerkleManifestFooter, RulesSnapshot}`
- **RFC**: [0002-sem-cache-two-axis-meta-and-merkle-manifests.md](../../docs/rfc/0002-sem-cache-two-axis-meta-and-merkle-manifests.md)
- **JSON Schema**: [sem_cache.schema.json](../../schemas/v1/sem_cache.schema.json)
- **Test Vector**: [sem_cache.jsonl](../../vectors/v1/sem_cache.jsonl)

Defines the additive v1.x incremental semantic cache header (`sem/<law_id>.jsonl`
line-1 `_meta`, at most `MAX_META_FIRST_LINE_BYTES` = 64 KiB) with two-axis
`code_ver::rules_ver` (each axis 16 lowercase hex; `code_ver`/`rules_ver` appear
together or not at all), optional `has_future: true` (the legacy spelling
`volatile` is rejected), 8-tuple `arts` dependency flags/seals with strictly
increasing `pos`, and producer fallback markers. Fallback dependence is marked
by non-empty `norm`/`kb_term` arrays or truthy auxiliary markers
`via_fallback`/`kb_rule`/`rescued`; none of these may appear on Class-A rows.
The `art_used_rules_hash` seal preimage is `klaw-art-used-rules-v1\n` followed
by sorted de-duplicated `norm:`/`kb_term:`/`kb_rule:` label lines; `none` is
exactly Class-A, `unsealed` is non-Class-A without a seal, and a sealed hash
implies a fallback hit.

Also defines the domain-separated Merkle directory manifests
(`sem/_manifest.jsonl`, `shards/_manifest.jsonl`): ids/file names must not
contain whitespace, control characters, `/`, or `..` (Merkle preimage
injection), `byte_len > 0`, and footers are domain-tagged record kinds
(`sem_manifest_footer` / `shard_manifest_footer`) whose roots must recompute
from the rows. Consumers must verify the on-disk file set **and** each file's
`stat` length against `byte_len` before trusting a manifest root; any mismatch
falls back to full hashing with a diagnostic, never silent reuse.

The rules snapshot wire format `sem/_rules_snap_<rules_ver>.json` is
`{schema: 2, rules_ver, content_sha256, norm_json, kb_json}`
(`RULES_SNAPSHOT_SCHEMA`); for 16-hex `rules_ver`, `norm_json` must be null and
`kb_json` must hash back to `rules_ver`.
