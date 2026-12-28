# api_worker contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/api_worker.schema.json`
> (Draft-07), positive vectors `vectors/v2/api_worker.jsonl`, negative
> single-fault vectors `vectors/v2/api_worker.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `api_worker`

- **Rust types**: `klaw_spec::api_worker::InputPin`
- **JSON Schema**: [api_worker.schema.json](../../schemas/v1/api_worker.schema.json)
- **Test Vector**: [api_worker.jsonl](../../vectors/v1/api_worker.jsonl)

Defines immutable `InputPin { spec_version, toolchain_sha256, payload_sha256 }` for reproducible API-to-worker handoff.
