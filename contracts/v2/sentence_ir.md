# sentence_ir contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/sentence_ir.schema.json`
> (Draft-07), positive vectors `vectors/v2/sentence_ir.jsonl`, negative
> single-fault vectors `vectors/v2/sentence_ir.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `sentence_ir`

- **Rust types**: `klaw_spec::sentence_ir::{ClauseParseResult, ClauseReading}`
- **JSON Schema**: [sentence_ir.schema.json](../../schemas/v1/sentence_ir.schema.json)
- **Test Vector**: [sentence_ir.jsonl](../../vectors/v1/sentence_ir.jsonl)

Defines three-way clause formalization outcomes: `ParsedReadings`, `FormalizationFailed`, and `SkippedByEnvelope`.
