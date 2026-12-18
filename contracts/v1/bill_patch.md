# Contract v1: `bill_patch`

- **Rust types**: `klaw_spec::bill_patch::{LegislativePatch, PartialAmendOp}`
- **JSON Schema**: [bill_patch.schema.json](../../schemas/v1/bill_patch.schema.json)
- **Test Vector**: [bill_patch.jsonl](../../vectors/v1/bill_patch.jsonl)

Defines enactment, full amendment, and granular partial amendment operations (`InsertUnit`, `DeleteUnit`, `ReplaceSpan`, `RenumberUnit`, `CrossLawAddendumPatch`, `TransitionalCondition`).
