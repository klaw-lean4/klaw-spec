# Contract v1: `verification`

- **Rust types**: `klaw_spec::verification::{RecordId, CitationEdge, DelegationEdge, NormRecord, FindingRecord, ConflictCertificate}`
- **JSON Schema**: [verification.schema.json](../../schemas/v1/verification.schema.json)
- **Test Vector**: [verification.jsonl](../../vectors/v1/verification.jsonl)

Defines content-addressed SHA-256 `RecordId`, citation/delegation graph edges, normative records, graded findings (`A|B|C|M|Abstained`), and conflict certificates.
