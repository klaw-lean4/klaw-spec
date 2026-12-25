# klaw-spec Specification Index

`klaw-spec` is the single source of truth for data contracts, JSON Schemas, OpenAPI specs, and governance tooling across the `klaw` ecosystem.

## v1 Contracts

| Module | Contract Doc | JSON Schema | Test Vector |
| --- | --- | --- | --- |
| `snapshot` | [snapshot.md](contracts/v1/snapshot.md) | [snapshot.schema.json](schemas/v1/snapshot.schema.json) | [snapshot.jsonl](vectors/v1/snapshot.jsonl) |
| `ast` | [ast.md](contracts/v1/ast.md) | [ast.schema.json](schemas/v1/ast.schema.json) | [ast.jsonl](vectors/v1/ast.jsonl) |
| `bill_patch` | [bill_patch.md](contracts/v1/bill_patch.md) | [bill_patch.schema.json](schemas/v1/bill_patch.schema.json) | [bill_patch.jsonl](vectors/v1/bill_patch.jsonl) |
| `sentence_ir` | [sentence_ir.md](contracts/v1/sentence_ir.md) | [sentence_ir.schema.json](schemas/v1/sentence_ir.schema.json) | [sentence_ir.jsonl](vectors/v1/sentence_ir.jsonl) |
| `verification` | [verification.md](contracts/v1/verification.md) | [verification.schema.json](schemas/v1/verification.schema.json) | [verification.jsonl](vectors/v1/verification.jsonl) |
| `store_abi` | [store_abi.md](contracts/v1/store_abi.md) | [store_abi.schema.json](schemas/v1/store_abi.schema.json) | [store_abi.jsonl](vectors/v1/store_abi.jsonl) |
| `api_worker` | [api_worker.md](contracts/v1/api_worker.md) | [api_worker.schema.json](schemas/v1/api_worker.schema.json) | [api_worker.jsonl](vectors/v1/api_worker.jsonl) |
| `sem_cache` | [sem_cache.md](contracts/v1/sem_cache.md) | [sem_cache.schema.json](schemas/v1/sem_cache.schema.json) | [sem_cache.jsonl](vectors/v1/sem_cache.jsonl) |
| `store_export` | [store_export.md](contracts/v1/store_export.md) | [store_export.schema.json](schemas/v1/store_export.schema.json) | [store_export.jsonl](vectors/v1/store_export.jsonl) |

## Schema Generation

`schemas/v1/*.schema.json` is a frozen Draft-07 contract. Regenerate only
through the canonical entry point `klaw_spec::schema_v1_for::<T>()` (settings:
`klaw_spec::v1_schema_settings()`), never through schemars defaults, which
target JSON Schema 2020-12. See the spec-rfc issue for the schemars 1.x
regeneration record.

## OpenAPI

- [openapi/v1/openapi.yaml](openapi/v1/openapi.yaml)
- [contracts/legacy-v0/README.md](contracts/legacy-v0/README.md)
