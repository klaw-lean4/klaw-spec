# Migration Record

Imported from `klaw-lean4/klaw-lean4@607125d8552e86190ad545dce7369da3eb3c2ee7`.

## Summary

- Extracted canonical v1 contracts into `crates/klaw-spec` with `#[serde(deny_unknown_fields)]`, JSON Schemas (`schemas/v1/`), and JSONL test vectors (`vectors/v1/`).
- Ported governance checks (`commit-check`, `pr-check`, `sensitive-scan`, `doc-path-check`, `deps-check`, `mention-audit`, `sensitive-guard`) into standalone `crates/klaw-gov`.
- Imported `db/openapi.yaml` to `openapi/v1/openapi.yaml` and documented 11 legacy `klaw-serve` routes under `x-klaw-undocumented-legacy-routes`.
- Added legacy format inventory in [contracts/legacy-v0/README.md](contracts/legacy-v0/README.md).
