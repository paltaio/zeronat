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
bin="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/$target/modem/zeronat"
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
  actual="$(qemu-mips "$bin" --version)"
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
dir="$CARGO_TARGET_DIR/mips-unknown-linux-musl/modem"
case "$SHIM_SIZE" in
  missing) exit 0 ;;
  failed) exit 42 ;;
esac
mkdir -p "$dir"
truncate -s "$SHIM_SIZE" "$dir/zeronat"
SHIM
  chmod +x "$tmp/bin/cargo"
  export PATH="$tmp/bin:$PATH" CARGO_TARGET_DIR="$tmp/target"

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
  echo "Modem build rejected $max_bytes bytes and accepted $((max_bytes - 1)) bytes"
)

"$REPO_ROOT/build.sh" --modem "$target"
check_elf
check_version
check_size_limit
