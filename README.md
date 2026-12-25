# klaw-spec

Canonical v1 data contracts, JSON Schemas, OpenAPI definitions, test vectors, and governance CLI (`klaw-gov`) for the `klaw` ecosystem.

## Workspace Crates

- `crates/klaw-spec`: Strictly-typed Rust contract definitions (`#[serde(deny_unknown_fields)]`), JSON Schema verification, and JSONL round-trip tests.
- `crates/klaw-gov`: Governance CLI (`commit-check`, `pr-check`, `sensitive-scan`, `doc-path-check`, `deps-check`, `mention-audit`, `sensitive-guard`).

## Quick Start

```bash
bash scripts/check.sh
```

Running `bash scripts/check.sh` builds `target/debug/klaw-gov` (and atomically refreshes the user cache binary `${XDG_CACHE_HOME:-$HOME/.cache}/klaw/klaw-gov`, respecting `CARGO_TARGET_DIR`) used by `.claude/hooks/sensitive-guard.sh` for the `.claude/settings.json` `PreToolUse` hook even in a minimal `PATH`.

See [SPEC.md](SPEC.md) for the contract index and [GOVERNANCE.md](GOVERNANCE.md) for versioning and review policy.
