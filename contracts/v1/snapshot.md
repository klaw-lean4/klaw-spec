# Contract v1: `snapshot`

- **Rust types**: `klaw_spec::snapshot::{SnapshotManifest, CorpusKind}`
- **JSON Schema**: [snapshot.schema.json](../../schemas/v1/snapshot.schema.json)
- **Test Vector**: [snapshot.jsonl](../../vectors/v1/snapshot.jsonl)

Defines immutable corpus snapshot manifests and conservation accounting (`input == ok + failed + skipped`).
