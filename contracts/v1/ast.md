# Contract v1: `ast`

- **Rust types**: `klaw_spec::ast::{DocUid, UnitCoord, ScopeEnvelope, CalendarDate, AstUnit}`
- **JSON Schema**: [ast.schema.json](../../schemas/v1/ast.schema.json)
- **Test Vector**: [ast.jsonl](../../vectors/v1/ast.jsonl)

Defines canonical statutory coordinates `(DocUid, ArtCode, ParaNo, ItemCode, SubCode)`, strictly validated Gregorian `CalendarDate` (`1..=9999`, leap-year aware), and `ScopeEnvelope` (`hierarchy_level` in `0..=9`).
