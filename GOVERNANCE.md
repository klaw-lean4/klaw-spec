# Governance (`v1.0.0-rc.1`)

## Versioning & Stability Policy

- **Current Status**: `v1.0.0-rc.1` (crate release `v0.1.0`).
- **v1.0.0 Freeze**: Freezing `v1.0.0` requires a human-approved Pull Request with sign-off from CODEOWNERS.
- **Minor Releases (`1.x`)**: Strictly additive-only (new optional fields, new enum variants only when documented as non-breaking, or new contract modules). Existing fields and semantics must not break.
- **Breaking Changes**: Require a new major contract version (`v2`), an approved `spec-rfc` issue, and explicit human approval.

## Enforcement

All klaw repositories enforce governance via `klaw-gov`:
- `commit-check`: Conventional commits (`feat|fix|refactor|spec|perf|test|docs|ci|ops|chore`), banned email checks, and mandatory `Agent-Session:` + `Verified-By:` trailers for `(klaw agent)` commits.
- `pr-check`: Required PR body sections, issue reference (`Fixes #` / `Refs #`), and mission label.
- `sensitive-scan` / `sensitive-guard`: Zero private IPs, server paths, tokens, or personal emails in public repositories.
- `doc-path-check`: All markdown links resolve to existing files in the repository tree.
- `deps-check`: Cross-repo Git dependencies must pin `tag =` or `rev =` (never `branch =`), with consistent tags per repository.
- `mention-audit`: Audits human `@login` mentions in single-text gate mode (`--text` / `stdin`, flagging `>= 2` repeated mentions) and repository-level post-audit mode (`--repo` / `--since` / `--format`, excluding Markdown code/quotes/HTML/links and distinguishing agent-signed posts).
