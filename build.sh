#!/usr/bin/env bash
set -euo pipefail

# Minimal static release builds via nightly build-std.
# Release builds default to host musl. Modem builds use cargo-zigbuild and default to MIPS.

MODEM_MAX_BYTES=4718592
modem=false
if [ "${1:-}" = --modem ]; then
  modem=true
  shift
fi
for t in "$@"; do
  if [[ "$t" == -* || -z "$t" ]]; then
    echo "Usage: ./build.sh [--modem] [target-triple ...]" >&2
    exit 2
  fi
done

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  if "$modem"; then
    targets=(mips-unknown-linux-musl)
  else
    targets=("$(rustc -vV | sed -n 's/^host: //p' | sed 's/-gnu$/-musl/')")
  fi
fi

base_flags="-Zlocation-detail=none -Zfmt-debug=none -Zunstable-options -Cpanic=immediate-abort -Cforce-unwind-tables=no --cfg curve25519_dalek_backend=\"serial\""
musl_flags="-Crelocation-model=static -Ctarget-feature=+crt-static -Clinker-features=+lld -Clink-self-contained=+linker -Clink-arg=-Wl,--icf=all -Clink-arg=-Wl,--build-id=none -Clink-arg=-Wl,-z,noseparate-code -Clink-arg=-Wl,--no-eh-frame-hdr -Clink-arg=-Wl,-O2"
modem_musl_flags="-Crelocation-model=static -Ctarget-feature=+crt-static -Clink-self-contained=no -Clink-arg=-Wl,--build-id=none -Clink-arg=-Wl,--no-eh-frame-hdr -Clink-arg=-Wl,-O2"

target_dir="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
for t in "${targets[@]}"; do
  if "$modem"; then
    export RUSTFLAGS="$base_flags $modem_musl_flags"
    cargo +nightly zigbuild \
      --target-dir "$target_dir" \
      --locked \
      --no-default-features \
      --profile modem \
      -Z build-std=std,panic_abort \
      -Z build-std-features=optimize_for_size \
      --target "$t"
    bin="$target_dir/$t/modem/zeronat"
    if [ ! -f "$bin" ] || [ ! -s "$bin" ]; then
      echo "Missing or empty modem binary: $bin" >&2
      exit 1
    fi
    size="$(stat -c%s "$bin")"
    printf '%s  %s bytes\n' "$t" "$size"
    if [ "$size" -ge "$MODEM_MAX_BYTES" ]; then
      echo "$bin is $size bytes, must be smaller than $MODEM_MAX_BYTES bytes" >&2
      exit 1
    fi
    continue
  fi

  RUSTFLAGS="$base_flags"
  case "$t" in
    *-musl*) RUSTFLAGS="$RUSTFLAGS $musl_flags" ;;
  esac
  if [ "$t" = armv7-unknown-linux-musleabihf ]; then
    RUSTFLAGS="$RUSTFLAGS -Ctarget-feature=+thumb-mode"
  fi
  export RUSTFLAGS
  cargo +nightly build \
    --target-dir "$target_dir" \
    -Z build-std=std,panic_abort \
    -Z build-std-features=optimize_for_size \
    --target "$t" --release
  bin="$target_dir/$t/release/zeronat"
  printf '%s  %s bytes\n' "$t" "$(stat -c%s "$bin")"
done
