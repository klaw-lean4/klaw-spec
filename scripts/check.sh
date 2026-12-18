#!/usr/bin/env bash
set -euo pipefail

bash -n scripts/check.sh
cargo build --locked --workspace
cargo test --locked --workspace
echo "CHECK OK"
