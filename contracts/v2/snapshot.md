# snapshot contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/snapshot.schema.json`
> (Draft-07), positive vectors `vectors/v2/snapshot.jsonl`, negative
> single-fault vectors `vectors/v2/snapshot.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `snapshot`

- **Rust types**: `klaw_spec::snapshot::{SnapshotManifest, CorpusKind}`
- **JSON Schema**: [snapshot.schema.json](../../schemas/v2/snapshot.schema.json)
- **Test Vector**: [snapshot.jsonl](../../vectors/v2/snapshot.jsonl)

Defines immutable corpus snapshot manifests and conservation accounting (`input == ok + failed + skipped`).
