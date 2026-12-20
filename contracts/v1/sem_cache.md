# Contract v1: `sem_cache`

- **Rust types**: `klaw_spec::sem_cache::{SemCacheContractRecord, SemMetaHeader, SemArticleTuple, SemManifestEntry, ShardManifestEntry, MerkleManifestFooter}`
- **RFC**: [0002-sem-cache-two-axis-meta-and-merkle-manifests.md](../../docs/rfc/0002-sem-cache-two-axis-meta-and-merkle-manifests.md)
- **JSON Schema**: [sem_cache.schema.json](../../schemas/v1/sem_cache.schema.json)
- **Test Vector**: [sem_cache.jsonl](../../vectors/v1/sem_cache.jsonl)

Defines the additive v1.x incremental semantic cache header (`sem/<law_id>.jsonl` line-1 `_meta` with two-axis `code_ver::rules_ver`, 8-tuple `arts` dependency flags/seals, and `ksem-front` `norm`/`kb_term` fallback markers) and the domain-separated Merkle directory manifests (`sem/_manifest.jsonl` and `shards/_manifest.jsonl`).
