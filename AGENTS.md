# AGENTS.md

Guidelines for AI coding agents working in `klaw-spec`:

1. **Public Repo Hygiene**: Never commit private IPs, internal hostnames, internal server paths, tokens, or personal emails. Always run `klaw-gov sensitive-scan --all-files`.
2. **Schema & Vector Parity**: Any change to `crates/klaw-spec` types must update `schemas/v1/*.schema.json` and `vectors/v1/*.jsonl` and pass `bash scripts/check.sh`.
3. **Commit Format**: Use Conventional Commits (`type(scope): summary`). Agent commits (`(klaw agent)` in author name) MUST include `Agent-Session:` and `Verified-By:` trailers.
4. **Governance**: Follow [GOVERNANCE.md](GOVERNANCE.md) (`v1.0.0-rc.1`). Breaking contract changes require a `spec-rfc` issue and human approval.
