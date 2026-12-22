#!/usr/bin/env bash
set -euo pipefail

# Minimal static release builds via nightly build-std.
# Release builds default to host musl. Modem builds default to MIPS.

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

base_flags="-Zlocation-detail=none -Zfmt-debug=none -Zunstable-options -Cpanic=immediate-abort -Cforce-unwind-tables=no -Cllvm-args=-enable-global-merge-func"
musl_flags="-Crelocation-model=static -Ctarget-feature=+crt-static -Clinker-features=+lld -Clink-self-contained=+linker -Clink-arg=-Wl,--icf=all -Clink-arg=-Wl,--build-id=none -Clink-arg=-Wl,-z,noseparate-code -Clink-arg=-Wl,--no-eh-frame-hdr -Clink-arg=-Wl,-O2"
modem_musl_flags="-Crelocation-model=static -Ctarget-feature=+crt-static -Clink-self-contained=no -Clink-arg=-Wl,--build-id=none -Clink-arg=-Wl,--no-eh-frame-hdr -Clink-arg=-Wl,-O2"

nightly_sysroot=""
nightly_host=""
init_nightly_tools() {
  if [ -z "$nightly_sysroot" ]; then
    nightly_sysroot="$(rustc +nightly --print sysroot)"
    nightly_host="$(rustc +nightly -vV | sed -n 's/^host: //p')"
  fi
}

strip_mips_sections() {
  local bin="$1"
  # Skip non-ELF stubs used by size-limit unit checks.
  if ! printf '\177ELF' | cmp -s -n 4 - "$bin"; then
    return 0
  fi
  init_nightly_tools
  local objcopy="$nightly_sysroot/lib/rustlib/$nightly_host/bin/rust-objcopy"
  if [ -x "$objcopy" ]; then
    LD_LIBRARY_PATH="$nightly_sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      "$objcopy" -R .pdr -R .comment -R .mdebug.abi32 -R .mdebug.abi64 "$bin" "${bin}.tmp"
    mv -f "${bin}.tmp" "$bin"
  fi
}

# Build a rust-lld wrapper backed by Zig's -Os MIPS musl libc so modem builds
# link with --icf=all, -z noseparate-code, and smaller C runtime objects.
setup_mips_musl_linker() {
  local target="$1" wrapper="$2" zig_target lld_emul
  case "$target" in
    mips-unknown-linux-musl)
      zig_target="mips-linux-musleabi"
      lld_emul="elf32btsmip"
      ;;
    mipsel-unknown-linux-musl)
      zig_target="mipsel-linux-musleabi"
      lld_emul="elf32ltsmip"
      ;;
    *) return 1 ;;
  esac
  command -v zig >/dev/null 2>&1 || return 1
  init_nightly_tools
  local lld="$nightly_sysroot/lib/rustlib/$nightly_host/bin/rust-lld"
  [ -x "$lld" ] || return 1
  if [ -x "$wrapper" ] && grep -Fq "$lld" "$wrapper"; then
    return 0
  fi

  local probe zout crt1 libc libzigc libcrt
  probe="$(mktemp -d)"
  printf 'int main(void){return 0;}\n' > "$probe/t.c"
  zout="$(cd "$probe" && zig cc -target "$zig_target" -mcpu=mips32r2+soft_float -static -Os -v t.c -o t 2>&1)" || {
    rm -rf "$probe"
    return 1
  }
  rm -rf "$probe"

  crt1="$(printf '%s\n' "$zout" | grep -oE '/[^ ]*/crt1\.o' | head -n 1 || true)"
  libc="$(printf '%s\n' "$zout" | grep -oE '/[^ ]*/libc\.a' | head -n 1 || true)"
  libzigc="$(printf '%s\n' "$zout" | grep -oE '/[^ ]*/libzigc\.a' | head -n 1 || true)"
  libcrt="$(printf '%s\n' "$zout" | grep -oE '/[^ ]*/libcompiler_rt\.a' | head -n 1 || true)"
  [ -n "$crt1" ] && [ -n "$libc" ] && [ -n "$libzigc" ] && [ -n "$libcrt" ] || return 1

  mkdir -p "$(dirname "$wrapper")"
  cat > "$wrapper" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "\$@"; do
  case "\$a" in
    -no-pie|-nodefaultlibs|-lc|-lunwind|-static|-Wl,--eh-frame-hdr|-Wl,-Bdynamic) continue ;;
    -Wl,*)
      IFS=, read -ra parts <<< "\${a#-Wl,}"
      for p in "\${parts[@]}"; do
        case "\$p" in
          --eh-frame-hdr|-Bdynamic) continue ;;
          *) args+=("\$p") ;;
        esac
      done
      ;;
    *) args+=("\$a") ;;
  esac
done
exec "$lld" -flavor gnu -m "$lld_emul" -static --gc-sections --icf=all --build-id=none -z noseparate-code --no-eh-frame-hdr -O2 "$crt1" "\${args[@]}" --start-group "$libc" "$libzigc" "$libcrt" --end-group
EOF
  chmod +x "$wrapper"
}

target_dir="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
for t in "${targets[@]}"; do
  if "$modem"; then
    mkdir -p "$target_dir"
    abs_target_dir="$(cd "$target_dir" && pwd)"
    mips_linker="$abs_target_dir/.mips-musl-ld-$t"
    if setup_mips_musl_linker "$t" "$mips_linker"; then
      export RUSTFLAGS="$base_flags -Crelocation-model=static -Ctarget-feature=+crt-static -Clink-self-contained=no -Clinker=$mips_linker -Cllvm-args=-mips-tail-calls=1"
      cargo +nightly build \
        --target-dir "$target_dir" \
        --locked \
        --no-default-features \
        --profile modem \
        -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size \
        --target "$t"
    else
      export RUSTFLAGS="$base_flags $modem_musl_flags"
      case "$t" in
        mips*) export RUSTFLAGS="$RUSTFLAGS -Cllvm-args=-mips-tail-calls=1" ;;
      esac
      cargo +nightly zigbuild \
        --target-dir "$target_dir" \
        --locked \
        --no-default-features \
        --profile modem \
        -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size \
        --target "$t"
    fi
    bin="$target_dir/$t/modem/zeronat"
    if [ ! -f "$bin" ] || [ ! -s "$bin" ]; then
      echo "Missing or empty modem binary: $bin" >&2
      exit 1
    fi
    case "$t" in
      mips*) strip_mips_sections "$bin" ;;
    esac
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
  case "$t" in
    x86_64-*|aarch64-*) RUSTFLAGS="$RUSTFLAGS -Cllvm-args=-enable-machine-outliner=always" ;;
    armv7-*) RUSTFLAGS="$RUSTFLAGS -Ctarget-feature=+thumb-mode -Cllvm-args=-enable-machine-outliner=always" ;;
    mips*) RUSTFLAGS="$RUSTFLAGS -Crelocation-model=static -Cllvm-args=-mips-tail-calls=1" ;;
  esac
  export RUSTFLAGS
  cargo +nightly build \
    --target-dir "$target_dir" \
    -Z build-std=std,panic_abort \
    -Z build-std-features=optimize_for_size \
    --target "$t" --release
  bin="$target_dir/$t/release/zeronat"
  case "$t" in
    mips*) strip_mips_sections "$bin" ;;
  esac
  printf '%s  %s bytes\n' "$t" "$(stat -c%s "$bin")"
done
