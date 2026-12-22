#!/usr/bin/env bash
set -euo pipefail

bash -n scripts/check.sh
cargo build --locked --workspace
cargo clippy --locked -p klaw-gov --all-targets -- -D warnings
cargo test --locked --workspace
cargo run --locked -p klaw-gov -- supply-chain-check --root .
echo "CHECK OK"
