#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --size-only ) ]]; then
  echo "Usage: $0 [--size-only]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"
target=mips-unknown-linux-musl
target_dir="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-$REPO_ROOT/target}}"
export CARGO_TARGET_DIR="$target_dir"
bin="$target_dir/$target/modem/zeronat"
max_bytes=4718592

fail() {
  echo "$*" >&2
  exit 1
}

check_elf() {
  local size format abi
  [[ -f "$bin" && -x "$bin" ]] || fail "Missing or non-executable binary: $bin"
  size="$(stat -c%s "$bin")"
  printf '%s  %s bytes\n' "$bin" "$size"
  (( size > 0 && size < max_bytes )) || fail "Expected a binary smaller than $max_bytes bytes"

  format="$(file -b "$bin")"
  [[ "$format" == "ELF 32-bit MSB executable, MIPS, MIPS32 rel2 "* &&
     "$format" == *", statically linked,"* && "$format" == *", stripped" ]] ||
    fail "Unexpected ELF format: $format"
  abi="$(readelf -A "$bin")"
  grep -Fxq 'ISA: MIPS32r2' <<<"$abi" || fail "Expected MIPS32r2"
  grep -Fxq 'FP ABI: Soft float' <<<"$abi" || fail "Expected soft float"
}

check_version() {
  local version actual
  version="$(awk -F '"' '
    /^\[/ { workspace = ($0 == "[workspace.package]") }
    workspace && /^version[[:space:]]*=/ { print $2; exit }
  ' Cargo.toml)"
  [[ -n "$version" ]] || fail "Missing workspace version in Cargo.toml"
  actual="$(timeout -k 1 10 qemu-mips "$bin" --version)"
  [[ "$actual" == "zeronat $version" ]] || fail "Unexpected version: $actual"
  echo "$actual"
}

check_size_limit() (
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir "$tmp/bin"
  cat >"$tmp/bin/cargo" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
while (( $# )) && [[ "$1" != --target-dir ]]; do shift; done
if (( $# < 2 )) || [[ -z "$2" ]]; then
  echo "Missing --target-dir" >&2
  exit 2
fi
dir="$2/mips-unknown-linux-musl/modem"
case "$SHIM_SIZE" in
  missing) exit 0 ;;
  failed) exit 42 ;;
esac
mkdir -p "$dir"
truncate -s "$SHIM_SIZE" "$dir/zeronat"
SHIM
  chmod +x "$tmp/bin/cargo"
  export PATH="$tmp/bin:$PATH" CARGO_TARGET_DIR="$tmp/shim-target"

  check_build() {
    local status=0
    SHIM_SIZE="$1" "$REPO_ROOT/build.sh" --modem "$target" >"$tmp/out" 2>"$tmp/err" || status=$?
    if (( status != $2 )); then
      cat "$tmp/out" "$tmp/err" >&2
      fail "Cargo shim $1 returned build status $status, expected $2"
    fi
  }

  check_build failed 42
  check_build missing 1
  check_build 0 1
  check_build failed 42
  check_build "$max_bytes" 1
  grep -Fq "$max_bytes" "$tmp/err" || fail "Missing size limit error"
  check_build "$((max_bytes - 1))" 0
  check_build failed 42

  cd "$tmp"
  mkdir -p "default-target/$target/modem"
  ln -s default-target target
  truncate -s 1024 "default-target/$target/modem/zeronat"
  unset CARGO_TARGET_DIR
  export CARGO_BUILD_TARGET_DIR="$tmp/alt-target"
  check_build "$max_bytes" 1
  grep -Fq "$CARGO_BUILD_TARGET_DIR/$target/modem/zeronat is $max_bytes bytes" "$tmp/err" ||
    fail "Expected the size check to reject the redirected binary"
  echo "Modem build rejected $max_bytes bytes and accepted $((max_bytes - 1)) bytes"
)

reject() {
  local reason="$1" status=0
  shift
  timeout -k 1 10 qemu-mips "$bin" server "$@" >"$tmp/error" 2>&1 || status=$?
  [[ "$status" == 1 ]] && grep -Fq -- "error: $reason" "$tmp/error" ||
    fail "Expected '$reason' for server $* (exit $status)"
}

check_cli() {
  local flag
  timeout -k 1 10 qemu-mips "$bin" --help >"$tmp/help"
  for flag in --raw-iface --raw-ebtables --workers --exit-after; do
    grep -Fq -- "$flag" "$tmp/help" || fail "Missing $flag in --help"
  done
  for flag in --workers --exit-after; do
    reject "$flag must be a positive integer" "$flag" 0
  done
  reject '--raw-bridge and --raw-ebtables require --raw-iface' --raw-ebtables
  reject '--raw-bridge and --raw-ebtables require --raw-iface' --raw-bridge br0
  reject '--raw-iface conflicts with TAP' --raw-iface eth0 --tap tap0
  reject '--raw-iface conflicts with TAP, TUN, bridge, exit and port forwarding options' --raw-iface eth0 --tcp 80
  echo "MIPS help and CLI conflicts passed"
}

count_clone_syscalls() {
  # QEMU 10 prints the MIPS O32 clone3 number when it lacks a trace entry.
  awk '/^[0-9]+ (clone3?\(|Unknown syscall 4435$)/ { n++ } END { print n+0 }'
}

check_clone_counter() {
  local call
  for call in 'clone(...)' 'clone3(...)' 'Unknown syscall 4435'; do
    [[ "$(count_clone_syscalls <<<"123 $call")" == 1 ]] || fail "Missed $call"
  done
  for call in 'Unknown syscall 4999' 'Unknown syscall 44350'; do
    [[ "$(count_clone_syscalls <<<"123 $call")" == 0 ]] || fail "Counted $call as clone"
  done
}

check_threads() {
  local clones
  check_clone_counter
  timeout -k 1 15 qemu-mips -strace "$bin" server --bind 127.0.0.1 --control 0 \
    --exit-after 2 2>"$tmp/trace" || fail "MIPS server failed under -strace"
  grep -Eq '^[0-9]+ listen\(.*\) = 0' "$tmp/trace" || fail "Missing successful listen in guest trace"
  grep -Eq '^[0-9]+ exit_group\(0\)' "$tmp/trace" || fail "Missing guest exit in trace"
  clones="$(count_clone_syscalls <"$tmp/trace")"
  echo "MIPS default server guest clone/clone3 calls: $clones"
  (( clones == 0 )) || fail "MIPS server created a thread"
}

check_noise() {
  local port addr i
  port="$(python3 - <<'PYPORT'
import socket
with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    tcp.bind(("127.0.0.1", 0))
    udp.bind(tcp.getsockname())
    print(tcp.getsockname()[1])
PYPORT
)"
  addr="127.0.0.1:$port"
  timeout -k 1 15 qemu-mips "$bin" server --bind 127.0.0.1 --control "$port" \
    --id smoke --exit-after 5 >"$tmp/server" 2>&1 &
  server_pid=$!
  for ((i=0; i<50; i++)); do
    kill -0 "$server_pid" 2>/dev/null || fail "MIPS server exited before admin snapshot"
    if timeout -k 1 5 qemu-mips "$bin" admin show --server "$addr" >"$tmp/show" 2>"$tmp/admin"; then
      grep -Eq "^  smoke +connected  127\\.0\\.0\\.1:$port  clients 0  bridge 0" "$tmp/show" ||
        fail "Unexpected MIPS admin snapshot"
      wait "$server_pid" || fail "MIPS server shutdown failed"
      server_pid=
      echo "MIPS loopback Noise ChaCha20-Poly1305 admin snapshot passed"
      return
    fi
    sleep 0.05
  done
  fail "MIPS admin could not fetch an authenticated snapshot"
}

cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}

"$REPO_ROOT/build.sh" --modem "$target"
check_elf
check_version
check_size_limit
if [[ "${1:-}" != --size-only ]]; then
  tmp="$(mktemp -d)"
  server_pid=
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  unset ZERONAT_SECRET ZERONAT_ADMIN_SECRET ZERONAT_CLIENT_ID ZERONAT_CLIENT_SECRET
  ZERONAT_SEED="$(openssl rand -hex 32)"
  export ZERONAT_SEED
  check_cli
  check_threads
  check_noise
fi
