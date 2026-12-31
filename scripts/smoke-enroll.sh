#!/usr/bin/env bash
# Exercise the same foreground commands a user runs, with a disposable identity.
set -euo pipefail
bin=${1:-./target/release/mymesh}
work=$(mktemp -d)
cleanup() {
  if [[ -n "${agent:-}" ]]; then
    kill "$agent" 2>/dev/null || true
    wait "$agent" || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
export HOME="$work" XDG_RUNTIME_DIR="$work" MYMESH_HOME="$work/node"
"$bin" init --label smoke >/dev/null
for shell in bash fish zsh; do
  "$bin" completions "$shell" >/dev/null
done

session="$MYMESH_HOME/data/enroll-session.json"
if timeout 15 "$bin" enroll start --timeout 1 >"$work/expiry" 2>&1; then
  exit 1
fi
grep -q 'enrollment timed out' "$work/expiry"
test ! -e "$session"

"$bin" serve >"$work/agent" 2>&1 &
agent=$!
for _ in {1..100}; do
  grep -q 'dial proxy' "$work/agent" && break
  sleep 0.1
done
grep -q 'dial proxy' "$work/agent"
if timeout 10 "$bin" enroll start >"$work/conflict" 2>&1; then
  exit 1
fi
grep -q 'Stop mymesh serve' "$work/conflict"
test ! -e "$session"
kill -0 "$agent"
