# store_abi contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/store_abi.schema.json`
> (Draft-07), positive vectors `vectors/v2/store_abi.jsonl`, negative
> single-fault vectors `vectors/v2/store_abi.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `store_abi`

- **Rust types**: `klaw_spec::store_abi::{StoreManifestHeader, SectionDigest}`
- **JSON Schema**: [store_abi.schema.json](../../schemas/v1/store_abi.schema.json)
- **Test Vector**: [store_abi.jsonl](../../vectors/v1/store_abi.jsonl)

Defines binary store manifest headers (`schema_major` and per-section byte offsets, lengths, and SHA-256 digests).
