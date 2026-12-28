# bill_patch contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/bill_patch.schema.json`
> (Draft-07), positive vectors `vectors/v2/bill_patch.jsonl`, negative
> single-fault vectors `vectors/v2/bill_patch.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `bill_patch`

- **Rust types**: `klaw_spec::bill_patch::{LegislativePatch, PartialAmendOp}`
- **JSON Schema**: [bill_patch.schema.json](../../schemas/v1/bill_patch.schema.json)
- **Test Vector**: [bill_patch.jsonl](../../vectors/v1/bill_patch.jsonl)

Defines enactment, full amendment, and granular partial amendment operations (`InsertUnit`, `DeleteUnit`, `ReplaceSpan`, `RenumberUnit`, `CrossLawAddendumPatch`, `TransitionalCondition`).
