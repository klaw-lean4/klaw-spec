#!/usr/bin/env bash
set -euo pipefail

bash -n scripts/check.sh
sh -n .claude/hooks/sensitive-guard.sh
test -x .claude/hooks/sensitive-guard.sh
cargo build --locked --workspace
cargo clippy --locked -p klaw-gov --all-targets -- -D warnings
target_dir="${CARGO_TARGET_DIR:-target}"
case "$target_dir" in
  /*) ;;
  *) target_dir="$PWD/$target_dir" ;;
esac
gov_bin="$target_dir/debug/klaw-gov"
if [ -x "$gov_bin" ] && [ -n "${HOME:-}" ] && [ -d "$HOME" ] && [ -w "$HOME" ]; then
  cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/klaw"
  mkdir -p "$cache_dir"
  tmp_bin="$cache_dir/.klaw-gov.tmp.$$"
  cp "$gov_bin" "$tmp_bin"
  chmod +x "$tmp_bin"
  mv -f "$tmp_bin" "$cache_dir/klaw-gov"
fi
cargo test --locked --workspace
cargo run --locked -p klaw-gov -- supply-chain-check --root .
echo "CHECK OK"
