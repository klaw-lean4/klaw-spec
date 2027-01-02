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

## v2 Contracts (RFC-0004)

v2 is dual-retained beside frozen v1: tightened Draft-07 schemas,
positive + single-fault negative vectors (parse/schema/semantic
stages, fixed reason codes), and the semantic `validate_v2`
obligation. Generate via `klaw_spec::v2::schema_v2(module)`; validate
via `validate_v2_record_str` / `validate_v2_stream_str`. v1 artifacts
must never be silently promoted to v2.

| Module | Contract Doc | JSON Schema | Test Vectors |
| --- | --- | --- | --- |
| `snapshot` | [snapshot.md](contracts/v2/snapshot.md) | [snapshot.schema.json](schemas/v2/snapshot.schema.json) | [snapshot.jsonl](vectors/v2/snapshot.jsonl) + [snapshot.neg.jsonl](vectors/v2/snapshot.neg.jsonl) |
| `ast` | [ast.md](contracts/v2/ast.md) | [ast.schema.json](schemas/v2/ast.schema.json) | [ast.jsonl](vectors/v2/ast.jsonl) + [ast.neg.jsonl](vectors/v2/ast.neg.jsonl) |
| `bill_patch` | [bill_patch.md](contracts/v2/bill_patch.md) | [bill_patch.schema.json](schemas/v2/bill_patch.schema.json) | [bill_patch.jsonl](vectors/v2/bill_patch.jsonl) + [bill_patch.neg.jsonl](vectors/v2/bill_patch.neg.jsonl) |
| `sentence_ir` | [sentence_ir.md](contracts/v2/sentence_ir.md) | [sentence_ir.schema.json](schemas/v2/sentence_ir.schema.json) | [sentence_ir.jsonl](vectors/v2/sentence_ir.jsonl) + [sentence_ir.neg.jsonl](vectors/v2/sentence_ir.neg.jsonl) |
| `verification` | [verification.md](contracts/v2/verification.md) | [verification.schema.json](schemas/v2/verification.schema.json) | [verification.jsonl](vectors/v2/verification.jsonl) + [verification.neg.jsonl](vectors/v2/verification.neg.jsonl) |
| `store_abi` | [store_abi.md](contracts/v2/store_abi.md) | [store_abi.schema.json](schemas/v2/store_abi.schema.json) | [store_abi.jsonl](vectors/v2/store_abi.jsonl) + [store_abi.neg.jsonl](vectors/v2/store_abi.neg.jsonl) |
| `api_worker` | [api_worker.md](contracts/v2/api_worker.md) | [api_worker.schema.json](schemas/v2/api_worker.schema.json) | [api_worker.jsonl](vectors/v2/api_worker.jsonl) + [api_worker.neg.jsonl](vectors/v2/api_worker.neg.jsonl) |
| `sem_cache` | [sem_cache.md](contracts/v2/sem_cache.md) | [sem_cache.schema.json](schemas/v2/sem_cache.schema.json) | [sem_cache.jsonl](vectors/v2/sem_cache.jsonl) + [sem_cache.neg.jsonl](vectors/v2/sem_cache.neg.jsonl) |
| `store_export` | [store_export.md](contracts/v2/store_export.md) | [store_export.schema.json](schemas/v2/store_export.schema.json) | [store_export.jsonl](vectors/v2/store_export.jsonl) + [store_export.neg.jsonl](vectors/v2/store_export.neg.jsonl) |

## Schema Generation

`schemas/v1/*.schema.json` is a frozen Draft-07 contract. Regenerate only
through the canonical entry point `klaw_spec::schema_v1_for::<T>()` (settings:
`klaw_spec::v1_schema_settings()`), never through schemars defaults, which
target JSON Schema 2020-12. See the spec-rfc issue for the schemars 1.x
regeneration record.

## OpenAPI

- [openapi/v1/openapi.yaml](openapi/v1/openapi.yaml)
- [contracts/legacy-v0/README.md](contracts/legacy-v0/README.md)
