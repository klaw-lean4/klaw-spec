# Contract v1: `store_abi`

- **Rust types**: `klaw_spec::store_abi::{StoreManifestHeader, SectionDigest}`
- **JSON Schema**: [store_abi.schema.json](../../schemas/v1/store_abi.schema.json)
- **Test Vector**: [store_abi.jsonl](../../vectors/v1/store_abi.jsonl)

Defines binary store manifest headers (`schema_major` and per-section byte offsets, lengths, and SHA-256 digests).
