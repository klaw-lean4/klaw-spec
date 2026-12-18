# Legacy v0 Formats Inventory

Imported reference inventory from `klaw-lean4/klaw-lean4@607125d8552e86190ad545dce7369da3eb3c2ee7`.

These legacy v0 formats predate the canonical `klaw-spec` v1 contracts and are documented here for migration traceability only:

1. **Snapshot XML / JSONL v0**: Unversioned corpus dumps without `StreamHeader` or `Conservation` totals.
2. **AST / Unit v0**: Flat article JSON without `ScopeEnvelope` or strict `CalendarDate` validation.
3. **Sentence IR v0**: Implicit failure omission instead of explicit `FormalizationFailed` / `SkippedByEnvelope` variants.
4. **Verification / Findings v0**: Ad-hoc finding IDs instead of content-addressed SHA-256 `RecordId`.
5. **Undocumented `klaw-serve` routes**: 11 legacy HTTP endpoints marked `x-klaw-status: undocumented-legacy` in [openapi/v1/openapi.yaml](../../openapi/v1/openapi.yaml).
