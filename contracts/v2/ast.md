# ast contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/ast.schema.json`
> (Draft-07), positive vectors `vectors/v2/ast.jsonl`, negative
> single-fault vectors `vectors/v2/ast.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `ast`

- **Rust types**: `klaw_spec::ast::{DocUid, UnitCoord, ScopeEnvelope, CalendarDate, AstUnit}`
- **JSON Schema**: [ast.schema.json](../../schemas/v2/ast.schema.json)
- **Test Vector**: [ast.jsonl](../../vectors/v2/ast.jsonl)

Defines canonical statutory coordinates `(DocUid, ArtCode, ParaNo, ItemCode, SubCode)`, strictly validated Gregorian `CalendarDate` (`1..=9999`, leap-year aware), and `ScopeEnvelope` (`hierarchy_level` in `0..=9`).
