# store_export contract v2

> v2 (RFC-0004, klaw-spec#32): schema `schemas/v2/store_export.schema.json`
> (Draft-07), positive vectors `vectors/v2/store_export.jsonl`, negative
> single-fault vectors `vectors/v2/store_export.neg.jsonl` (parse/schema/
> semantic stages, fixed reason codes). Consumers MUST run strict
> duplicate-key parsing, Draft-07 schema evaluation, and semantic
> `validate_v2`; schema passage alone is a contract violation.
> v1 artifacts remain frozen and must not be silently promoted to v2
> (explicit version-mismatch rejection). The v1 text below is carried
> over except where RFC-0004 section 1.2 tightens it.

# Contract v1: `store_export`

- **Rust types**: `klaw_spec::store_export::{StoreExportContractRecord, StoreReportMetrics, ReportBundleManifest, LeanExportManifest, LeanLawInput, LeanEdgeInput}`
- **RFC**: [0003-store-export-schema-ids.md](../../docs/rfc/0003-store-export-schema-ids.md)
- **JSON Schema**: [store_export.schema.json](../../schemas/v1/store_export.schema.json)
- **Test Vector**: [store_export.jsonl](../../vectors/v1/store_export.jsonl)

Registers the `klaw-store` export `schema_id` constants
`klaw.store.v2.{report_metrics,report_bundle,lean_export}` as additive v1.x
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
digest before use. Digests alone do not bind a bundle to one generation or
bind manifest counts to companion contents, so consumers must additionally:
(a) require the `bundle_manifest.json` envelope (`store_version`,
`snap_date`, `source_manifest_sha256`, `ingest_fingerprint`) to equal the
enclosed `metrics.json` envelope (`ReportBundleManifest::
validate_against_metrics`) — a generation-A `metrics.json` listed with its
correct digest inside a generation-B bundle must be rejected, not reused;
and (b) recount the Lean companions (`laws.jsonl` records, the sum of their
`articles`, and the `edges`/`norms`/`conflicts` JSONL records) and require
equality with the manifest counts (`LeanExportManifest::
validate_companion_counts`) before trusting any count for reuse or inline
decisions. A mismatch rejects the bundle; counts are never advisory.
Report and Lean bundles use distinct markers and must not overwrite each other.

Count relations enforced where they hold by construction:
`active_laws_count <= laws_count`, `unique_units_count <= total_units_count`
with `(total_units_count == 0) == (unique_units_count == 0)`: a unit is a
sentence-IR text unit submitted to the store's de-duplicating unit pack,
`total_units_count` counts submissions with duplicates and
`unique_units_count` the distinct units stored, so a generation built
without a unit pack legally records both as `0` even with positive
laws/arts, while any submitted unit stores at least one distinct unit,
`arts_count > 0` and `arts_count >= laws_count` (metrics and Lean manifest;
every law carries at least one article), the per-kind map sums with every
recorded map value `> 0`, and
`inline_lean_conflicts_count == min(conflicts_count, 512)`.
`ext_sentinels_count` counts distinct unresolved external citation targets
(display names) in the store graph and is deliberately not bounded by
`edges_count`: a sentinel is recorded when an external reference is seen and
can remain after the only edge naming it is dropped or de-duplicated.
`superseded_laws_count` is a manifest-axis count separate from the graph
`laws_count` and is deliberately not bounded by it; zero
`edges_count`/`norms_count`/`conflicts_count`/`cases_count` are legal shapes
(a store may have none), so they are not rejected — the same enumeration as
RFC-0003, together with the all-or-nothing zero units pair above.

`LeanLawInput` identifier fields (`law_id`/`bare_id`/`kind`/`mst` — `mst`
is a serial-based identifier, not display text) and internal
`LeanEdgeInput` endpoints/`kind` share one identifier-token shape: non-empty,
no `/`, `\`, whitespace, control characters, `.` alone, or `..` anywhere.
Display fields are non-empty and control-free: `LeanLawInput.name`, and
`LeanEdgeInput.dst_law` when `is_external` is true, since an external edge
names the unresolved cited law by its display name (spaces and `/` are
legitimate), not by identifier. The external `dst_law` must additionally be
trim-stable (`dst_law == dst_law.trim()`, like `cases_by_court` keys) and free
of Unicode format (`Cf`) and line/paragraph separator (`Zl`/`Zp`,
`U+2028..=U+2029`) characters: it is a sentinel identity, so `" X "`,
`"X\u{200B}"`, or `"X\u{00AD}"` beside `"X"` would double-count one
unresolved target in `ext_sentinels_count` and fail to join. `law_id` must
be unique across `laws.jsonl` records: recount equality alone cannot see a
duplicated record standing in for a missing law, so consumers discharge
the collection obligation via `LeanExportManifest::
validate_companion_law_records` (per-record validation, `law_id`
uniqueness, record count and article sum bound to the manifest) before
trusting the counts. `effective` is a
calendar `YYYYMMDD` date, `promulgated` is empty or a calendar `YYYYMMDD`
date, `articles` must not be empty, must contain no duplicate
`(jo, jo_br, ord)` entry, and every `jo > 0`. Edge
`src_art_jo`/`dst_art_jo` are article numbers or `0` for a non-article
endpoint (whole-law citation, or a citation sourced from supplementary
provisions/annexes/preamble); `0` is a legitimate producer value.

Consumers must reject duplicate JSON object keys when parsing these artifacts
(no last-wins). Plain `serde_json::from_str` into these types does **not**
satisfy that rule for map fields (`files`, the count maps): duplicate map keys
parse last-wins. A conforming consumer must parse with a duplicate-key-rejecting
JSON parser (strict duplicate detection at every object level) before or while
deserializing into these types. Count-map keys must be non-empty labels without
whitespace/control characters, and `conflicts_by_grade` keys are exactly
`A|B|C|M|Abstained`; the exception is `cases_by_court`, whose keys are court
display names with legitimate internal spaces, so only emptiness,
leading/trailing whitespace, and control characters are rejected there.
