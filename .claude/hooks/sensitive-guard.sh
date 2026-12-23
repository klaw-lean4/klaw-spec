#!/bin/sh
set -eu

case "$0" in
  */*) script_dir=${0%/*} ;;
  *) script_dir=. ;;
esac
SCRIPT_DIR=$(CDPATH= cd -- "${script_dir:-/}" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

if [ -x "$REPO_ROOT/target/debug/klaw-gov" ]; then
  exec "$REPO_ROOT/target/debug/klaw-gov" sensitive-guard "$@"
fi
if [ -x "$REPO_ROOT/target/release/klaw-gov" ]; then
  exec "$REPO_ROOT/target/release/klaw-gov" sensitive-guard "$@"
fi
if command -v klaw-gov >/dev/null 2>&1; then
  exec klaw-gov sensitive-guard "$@"
fi

echo "sensitive-guard: klaw-gov binary not found under $REPO_ROOT/target/{debug,release} or PATH (run 'bash scripts/check.sh' first)" >&2
exit 2
