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
`manifest.v{N}.json`), with optional `ingest_fingerprint`; both are 64
lowercase hex on **all three** artifacts (uniform `validate_envelope`), so
bundles from a re-ingested generation with the same
`(store_version, snap_date)` are never silently reused. `snap_date` is a
canonical calendar `YYYY-MM-DD` (digits only, year > 0).

Bundle manifests must list **exactly** the required companion file set with
`(bytes, sha256)` digests, `bytes > 0`; extra entries, marker self-references
(`bundle_manifest.json` / `lean_export_manifest.json` inside `files`), and
path-like names are rejected. Consumers verify every file digest before use.
Report and Lean bundles use distinct markers and must not overwrite each other.

Count relations enforced where they hold by construction:
`active_laws_count <= laws_count`, `unique_units_count <= total_units_count`,
`arts_count > 0` (metrics and Lean manifest), the per-kind map sums, and
`inline_lean_conflicts_count == min(conflicts_count, 512)`.
`superseded_laws_count` is a manifest-axis count separate from the graph
`laws_count` and is deliberately not bounded by it; zero
`edges_count`/`norms_count`/`conflicts_count` are legal shapes (a store may
have none), so they are not rejected.

`LeanLawInput` identifier fields (`law_id`/`bare_id`/`kind`, edge endpoints)
are non-empty tokens without `/`, `\`, whitespace, or control characters;
display fields (`name`/`mst`) are non-empty and control-free. `effective` is a
calendar `YYYYMMDD` date, `promulgated` is empty or a calendar `YYYYMMDD`
date, and `articles` must not be empty with every `jo > 0`.

Consumers must reject duplicate JSON object keys when parsing these artifacts (no last-wins).
