# klaw-spec

Canonical v1 data contracts, JSON Schemas, OpenAPI definitions, test vectors, and governance CLI (`klaw-gov`) for the `klaw` ecosystem.

## Workspace Crates

- `crates/klaw-spec`: Strictly-typed Rust contract definitions (`#[serde(deny_unknown_fields)]`), JSON Schema verification, and JSONL round-trip tests.
- `crates/klaw-gov`: Governance CLI (`commit-check`, `pr-check`, `sensitive-scan`, `doc-path-check`, `deps-check`, `mention-audit`, `sensitive-guard`).

## Quick Start

```bash
bash scripts/check.sh
```

See [SPEC.md](SPEC.md) for the contract index and [GOVERNANCE.md](GOVERNANCE.md) for versioning and review policy.
