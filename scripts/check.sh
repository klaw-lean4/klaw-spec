#!/usr/bin/env bash
set -euo pipefail

bash -n scripts/check.sh
sh -n .claude/hooks/sensitive-guard.sh
test -x .claude/hooks/sensitive-guard.sh
cargo build --locked --workspace
cargo clippy --locked -p klaw-gov --all-targets -- -D warnings
if [ -n "${HOME:-}" ] && [ -d "$HOME" ] && [ -w "$HOME" ]; then
  cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/klaw"
  mkdir -p "$cache_dir"
  ln -sfn "$PWD/target/debug/klaw-gov" "$cache_dir/klaw-gov"
fi
cargo test --locked --workspace
cargo run --locked -p klaw-gov -- supply-chain-check --root .
echo "CHECK OK"
