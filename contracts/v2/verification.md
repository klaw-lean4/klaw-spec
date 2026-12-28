# verification contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/verification.schema.json`
> (Draft-07), positive vectors `vectors/v2/verification.jsonl`, negative
> single-fault vectors `vectors/v2/verification.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `verification`

- **Rust types**: `klaw_spec::verification::{RecordId, CitationEdge, DelegationEdge, NormRecord, FindingRecord, ConflictCertificate}`
- **JSON Schema**: [verification.schema.json](../../schemas/v2/verification.schema.json)
- **Test Vector**: [verification.jsonl](../../vectors/v2/verification.jsonl)

Defines content-addressed SHA-256 `RecordId`, citation/delegation graph edges, normative records, graded findings (`A|B|C|M|Abstained`), and conflict certificates.
