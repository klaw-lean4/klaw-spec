# Contract v1: `api_worker`

- **Rust types**: `klaw_spec::api_worker::InputPin`
- **JSON Schema**: [api_worker.schema.json](../../schemas/v1/api_worker.schema.json)
- **Test Vector**: [api_worker.jsonl](../../vectors/v1/api_worker.jsonl)

Defines immutable `InputPin { spec_version, toolchain_sha256, payload_sha256 }` for reproducible API-to-worker handoff.
