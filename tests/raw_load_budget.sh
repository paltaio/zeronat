#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if (( EUID != 0 )) || [[ ! -e /proc/1/ns/net || /proc/self/ns/net -ef /proc/1/ns/net ]]; then
  echo "Run as root in an isolated network namespace: unshare -n -- bash tests/raw_load_budget.sh" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
tmp="$(mktemp -d)"
cleanup() {
  trap '' INT TERM HUP
  local job i
  job="$(jobs -p)"
  if [[ -n "$job" ]]; then
    kill -TERM -- "-$job" 2>/dev/null || kill -TERM "$job" 2>/dev/null || true
    for ((i=0; i<50; i++)); do
      kill -0 -- "-$job" 2>/dev/null || break
      sleep 0.02
    done
    kill -KILL -- "-$job" 2>/dev/null || true
    wait "$job" 2>/dev/null || true
    for ((i=0; i<50; i++)); do
      kill -0 -- "-$job" 2>/dev/null || break
      sleep 0.02
    done
    if kill -0 -- "-$job" 2>/dev/null; then
      echo "Process group $job still present one second after SIGKILL" >&2
    fi
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

run() {
  local limit=$1
  shift
  # When timeout (PID 1) exits, Linux kills every remaining descendant.
  # Keep the test in a separate network namespace from its /proc/1.
  setsid unshare --pid --fork --kill-child --mount-proc -- \
    timeout --foreground -k 15 "$limit" unshare -n -- "$@" &
  wait "$!"
}

if [[ -z "${ZERONAT_BIN:-}" ]]; then
  run 600 cargo +stable build --profile modem --no-default-features --locked --bin zeronat
  ZERONAT_BIN="$CARGO_TARGET_DIR/modem/zeronat"
fi
[[ -x "$ZERONAT_BIN" ]] || { echo "Missing executable: $ZERONAT_BIN" >&2; exit 1; }
export ZERONAT_BIN
status=0
run 600 cargo +stable test --no-default-features --locked --test raw_veth_ebtables \
  -- --ignored --exact load::raw_load_budget --nocapture >"$tmp/result" || status=$?
cat "$tmp/result"
(( status == 0 )) || exit "$status"
grep -q '^Raw load passed ' "$tmp/result" || { echo "Load test did not complete" >&2; exit 1; }
