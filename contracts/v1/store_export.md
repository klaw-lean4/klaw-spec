# Contract v1: `store_export`

- **Rust types**: `klaw_spec::store_export::{StoreExportContractRecord, StoreReportMetrics, ReportBundleManifest, LeanExportManifest, LeanLawInput, LeanEdgeInput}`
- **RFC**: [0003-store-export-schema-ids.md](../../docs/rfc/0003-store-export-schema-ids.md)
- **JSON Schema**: [store_export.schema.json](../../schemas/v1/store_export.schema.json)
- **Test Vector**: [store_export.jsonl](../../vectors/v1/store_export.jsonl)

Registers the `klaw-store` export `schema_id` constants
`klaw.store.v1.{report_metrics,report_bundle,lean_export}` as additive v1.x
contract types. Counts are `u64`; unknown fields and unregistered/stale
`schema_id` values are rejected explicitly. Every artifact binds its source
store generation via `source_manifest_sha256` (SHA-256 of
`manifest.v{N}.json`, optional `ingest_fingerprint`), so bundles from a
re-ingested generation with the same `(store_version, snap_date)` are never
silently reused. Bundle manifests must list the required companion files with
`(bytes, sha256)` digests; consumers verify every file digest before use.
Report and Lean bundles use distinct markers (`bundle_manifest.json` vs
`lean_export_manifest.json`) and must not overwrite each other.

Consumers must reject duplicate JSON object keys when parsing these artifacts (no last-wins).

Zero edges/norms/conflicts/cases counts are legitimate for an empty slice; laws/arts counts must be positive.
