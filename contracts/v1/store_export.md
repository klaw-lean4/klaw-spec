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
`(bytes, sha256)` digests; extra entries, marker self-references
(`bundle_manifest.json` / `lean_export_manifest.json` inside `files`), and
path-like names are rejected. The always-nonempty companions
(`metrics.json`, `report.md`, `laws.jsonl`, `KLawStoreExport.lean`) require
`bytes > 0`. The variable JSONL companions (`findings.jsonl`, `edges.jsonl`,
`norms.jsonl`, `conflicts.jsonl`) may be legitimately zero bytes for an empty
slice, recorded as `bytes == 0` with the empty-file SHA-256
(`EMPTY_FILE_SHA256`); the equivalence `(bytes == 0) == (sha256 ==
EMPTY_FILE_SHA256)` is bidirectional for every companion, and for the Lean
export `(bytes == 0) == (count == 0)` also holds per file against
`edges_count`/`norms_count`/`conflicts_count` (`findings.jsonl` has no count
field, so only the digest equivalence applies). Consumers verify every file
digest before use.
Report and Lean bundles use distinct markers and must not overwrite each other.

Count relations enforced where they hold by construction:
`active_laws_count <= laws_count`, `unique_units_count <= total_units_count`,
`arts_count > 0` (metrics and Lean manifest), the per-kind map sums, and
`inline_lean_conflicts_count == min(conflicts_count, 512)`.
`superseded_laws_count` is a manifest-axis count separate from the graph
`laws_count` and is deliberately not bounded by it; zero
`edges_count`/`norms_count`/`conflicts_count`/`cases_count` are legal shapes
(a store may have none), so they are not rejected — the same enumeration as
RFC-0003.

`LeanLawInput` identifier fields (`law_id`/`bare_id`/`kind`) and
`LeanEdgeInput` endpoints/`kind` share one identifier-token shape: non-empty,
no `/`, `\`, whitespace, control characters, `.` alone, or `..` anywhere.
Display fields (`name`/`mst`) are non-empty and control-free. `effective` is a
calendar `YYYYMMDD` date, `promulgated` is empty or a calendar `YYYYMMDD`
date, `articles` must not be empty with every `jo > 0`, and edge
`src_art_jo`/`dst_art_jo` must likewise be `> 0` (0 is not an external
sentinel in this contract).

Consumers must reject duplicate JSON object keys when parsing these artifacts
(no last-wins). Plain `serde_json::from_str` into these types does **not**
satisfy that rule for map fields (`files`, the count maps): duplicate map keys
parse last-wins. A conforming consumer must parse with a duplicate-key-rejecting
JSON parser (strict duplicate detection at every object level) before or while
deserializing into these types. Count-map keys must be non-empty labels without
whitespace/control characters, and `conflicts_by_grade` keys are exactly
`A|B|C|M|Abstained`.

Consumers must verify bundle envelope equality with enclosed metrics.json and recount companion JSONL records/article sums against manifest counts before trusting them. ext_sentinels_count counts external citation sentinels and must not exceed edges_count.

Edge jo==0 denotes a law-level citation. External edge dst_law is a display name; internal dst_law is an identifier token. Count relations include arts_count >= laws_count/active_laws_count and ext_sentinels_count <= edges_count.
