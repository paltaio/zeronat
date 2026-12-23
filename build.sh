#!/usr/bin/env bash
set -euo pipefail

# Minimal static/dynamic release builds via nightly build-std.
# Release builds default to host musl. Modem builds default to MIPS.

MODEM_MAX_BYTES=4718592
modem=false
package=""
while [ $# -gt 0 ]; do
  case "$1" in
    --modem)
      modem=true
      shift
      ;;
    --package|-p)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Usage: ./build.sh [--modem] [--package <pkg>] [target-triple ...]" >&2
        exit 2
      fi
      package="$2"
      shift 2
      ;;
    -*)
      echo "Usage: ./build.sh [--modem] [--package <pkg>] [target-triple ...]" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

for t in "$@"; do
  if [[ "$t" == -* || -z "$t" ]]; then
    echo "Usage: ./build.sh [--modem] [--package <pkg>] [target-triple ...]" >&2
    exit 2
  fi
done

if "$modem" && [ -n "$package" ]; then
  echo "--modem and --package cannot be combined" >&2
  exit 2
fi

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  if "$modem"; then
    targets=(mips-unknown-linux-musl)
  else
    targets=("$(rustc -vV | sed -n 's/^host: //p' | sed 's/-gnu$/-musl/')")
  fi
fi

bin_name="${package:-zeronat}"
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

# Build a rust-lld wrapper backed by Zig's -Os musl/glibc sysroot so every
# Linux target links with --icf=all, -z noseparate-code, and matched ISA/ABI.
setup_zig_lld_linker() {
  local target="$1" wrapper="$2" zt cpu mode
  case "$target" in
    x86_64-unknown-linux-musl)        zt="x86_64-linux-musl";            cpu="x86_64";                             mode="static" ;;
    x86_64-unknown-linux-gnu)         zt="x86_64-linux-gnu.2.17";        cpu="x86_64";                             mode="pie" ;;
    i686-unknown-linux-musl)          zt="x86-linux-musl";               cpu="pentium4";                           mode="static" ;;
    i686-unknown-linux-gnu)           zt="x86-linux-gnu.2.17";           cpu="pentium4";                           mode="pie" ;;
    aarch64-unknown-linux-musl)       zt="aarch64-linux-musl";           cpu="generic";                            mode="static" ;;
    aarch64-unknown-linux-gnu)        zt="aarch64-linux-gnu.2.17";       cpu="generic";                            mode="pie" ;;
    armv5te-unknown-linux-musleabi)   zt="arm-linux-musleabi";           cpu="arm926ej_s";                         mode="static" ;;
    armv5te-unknown-linux-gnueabi)    zt="arm-linux-gnueabi.2.17";       cpu="arm926ej_s";                         mode="pie" ;;
    arm-unknown-linux-musleabi)       zt="arm-linux-musleabi";           cpu="arm1136j_s";                         mode="static" ;;
    arm-unknown-linux-gnueabi)        zt="arm-linux-gnueabi.2.17";       cpu="arm1136j_s";                         mode="pie" ;;
    arm-unknown-linux-musleabihf)     zt="arm-linux-musleabihf";         cpu="arm1176jzf_s";                       mode="static" ;;
    arm-unknown-linux-gnueabihf)      zt="arm-linux-gnueabihf.2.17";     cpu="arm1176jzf_s";                       mode="pie" ;;
    armv7-unknown-linux-musleabi)     zt="arm-linux-musleabi";           cpu="generic+v7a+soft_float-neon-vfp2-vfp3"; mode="static" ;;
    armv7-unknown-linux-gnueabi)      zt="arm-linux-gnueabi.2.17";       cpu="generic+v7a+soft_float-neon-vfp2-vfp3"; mode="pie" ;;
    armv7-unknown-linux-musleabihf)   zt="arm-linux-musleabihf";         cpu="generic+v7a+vfp3d16-neon-d32";       mode="static" ;;
    armv7-unknown-linux-gnueabihf)    zt="arm-linux-gnueabihf.2.17";     cpu="generic+v7a+vfp3d16-neon-d32";       mode="pie" ;;
    riscv64gc-unknown-linux-musl)     zt="riscv64-linux-musl";           cpu="generic_rv64+m+a+f+d+c";             mode="static" ;;
    riscv64gc-unknown-linux-gnu)      zt="riscv64-linux-gnu.2.27";       cpu="generic_rv64+m+a+f+d+c";             mode="pie" ;;
    mips-unknown-linux-musl)          zt="mips-linux-musleabi";          cpu="mips32r2+soft_float";                mode="static" ;;
    mips-unknown-linux-gnu)           zt="mips-linux-gnueabihf.2.17";    cpu="mips32r2";                           mode="nopie" ;;
    mipsel-unknown-linux-musl)        zt="mipsel-linux-musleabi";        cpu="mips32r2+soft_float";                mode="static" ;;
    mipsel-unknown-linux-gnu)         zt="mipsel-linux-gnueabihf.2.17";  cpu="mips32r2";                           mode="nopie" ;;
    mips64-unknown-linux-muslabi64)   zt="mips64-linux-muslabi64";       cpu="mips64r2";                           mode="static" ;;
    mips64-unknown-linux-gnuabi64)    zt="mips64-linux-gnuabi64.2.17";   cpu="mips64r2";                           mode="nopie" ;;
    mips64el-unknown-linux-muslabi64) zt="mips64el-linux-muslabi64";     cpu="mips64r2";                           mode="static" ;;
    mips64el-unknown-linux-gnuabi64)  zt="mips64el-linux-gnuabi64.2.17"; cpu="mips64r2";                           mode="nopie" ;;
    *) return 1 ;;
  esac
  command -v zig >/dev/null 2>&1 || return 1
  init_nightly_tools
  local lld="$nightly_sysroot/lib/rustlib/$nightly_host/bin/rust-lld"
  [ -x "$lld" ] || return 1

  local probe zout line
  local -a zflags=()
  case "$mode" in
    static) zflags=(-static) ;;
    pie)    zflags=(-fPIE -pie) ;;
    nopie)  zflags=(-fno-PIE -no-pie) ;;
  esac
  probe="$(mktemp -d)"
  printf 'int main(void){return 0;}\n' > "$probe/t.c"
  zout="$(cd "$probe" && zig cc -target "$zt" -mcpu="$cpu" "${zflags[@]}" -Os -v t.c -o t 2>&1)" || {
    rm -rf "$probe"
    return 1
  }
  rm -rf "$probe"

  line="$(printf '%s\n' "$zout" | grep '^ld\.lld ' | tail -n 1 || true)"
  [ -n "$line" ] || return 1

  local -a toks=() so_libs=() a_libs=() pre=() post=()
  local emul="" entry="" interp="" crt="" tok=""
  local seen_as_needed=false
  local i=0
  read -ra toks <<< "$line"
  while (( i < ${#toks[@]} )); do
    tok="${toks[i]}"
    case "$tok" in
      -m) emul="${toks[i+1]:-}"; i=$((i + 2)); continue ;;
      --entry) entry="${toks[i+1]:-}"; i=$((i + 2)); continue ;;
      --dynamic-linker) interp="${toks[i+1]:-}"; i=$((i + 2)); continue ;;
      --as-needed) seen_as_needed=true; i=$((i + 1)); continue ;;
    esac
    if ! "$seen_as_needed"; then
      case "$tok" in
        */crt1.o|*/Scrt1.o) crt="$tok" ;;
      esac
    else
      case "$tok" in
        *.a) a_libs+=("$tok") ;;
        *.so|*.so.*) so_libs+=("$tok") ;;
      esac
    fi
    i=$((i + 1))
  done
  if [ -z "$emul" ] || [ -z "$entry" ] || [ -z "$crt" ] || [ ${#a_libs[@]} -eq 0 ]; then
    return 1
  fi

  pre=("$lld" -flavor gnu -m "$emul" --entry "$entry")
  case "$mode" in
    static) pre+=(-static) ;;
    pie)    pre+=(-pie) ;;
  esac
  pre+=(--gc-sections --icf=all --build-id=none -z noseparate-code --no-eh-frame-hdr -O2 "$crt")
  if [ -n "$interp" ]; then
    pre+=(--dynamic-linker "$interp")
  fi
  if [ ${#so_libs[@]} -gt 0 ]; then
    post+=(--as-needed "${so_libs[@]}" --no-as-needed)
  fi
  post+=(--start-group "${a_libs[@]}" --end-group)

  local pre_cmd="" post_cmd=""
  printf -v pre_cmd '%q ' "${pre[@]}"
  printf -v post_cmd '%q ' "${post[@]}"

  mkdir -p "$(dirname "$wrapper")"
  cat > "$wrapper" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "\$@"; do
  case "\$a" in
    -no-pie|-pie|-nodefaultlibs|-static|-m32|-m64|-Wl,--eh-frame-hdr|-Wl,-Bdynamic|-Wl,-Bstatic|-B*|-fuse-ld=*) continue ;;
    -lc|-lm|-ldl|-lpthread|-lrt|-lutil|-lgcc_s|-lunwind) continue ;;
    -mfix-cortex-a53-843419) args+=(--fix-cortex-a53-843419) ;;
    -Wl,*)
      IFS=, read -ra parts <<< "\${a#-Wl,}"
      for p in "\${parts[@]}"; do
        case "\$p" in
          --eh-frame-hdr|-Bdynamic|-Bstatic) continue ;;
          *) args+=("\$p") ;;
        esac
      done
      ;;
    *) args+=("\$a") ;;
  esac
done
exec ${pre_cmd}"\${args[@]}" ${post_cmd}
EOF
  chmod +x "$wrapper"
}

target_arch_flags() {
  case "$1" in
    x86_64-*|aarch64-*) printf '%s' '-Cllvm-args=-enable-machine-outliner=always' ;;
    armv7-*) printf '%s' '-Ctarget-feature=+thumb-mode -Cllvm-args=-enable-machine-outliner=always' ;;
    mips*) printf '%s' '-Crelocation-model=static -Cllvm-args=-mips-tail-calls=1' ;;
  esac
}

target_dir="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
mkdir -p "$target_dir"
abs_target_dir="$(cd "$target_dir" && pwd)"

for t in "${targets[@]}"; do
  arch_flags="$(target_arch_flags "$t")"
  zig_linker="$abs_target_dir/.zig-lld-$t"

  if "$modem"; then
    if setup_zig_lld_linker "$t" "$zig_linker"; then
      export RUSTFLAGS="$base_flags -Crelocation-model=static -Ctarget-feature=+crt-static -Clink-self-contained=no -Clinker=$zig_linker${arch_flags:+ $arch_flags}"
      cargo +nightly build \
        --target-dir "$target_dir" \
        --locked \
        --no-default-features \
        --profile modem \
        -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size \
        --target "$t"
    else
      export RUSTFLAGS="$base_flags $modem_musl_flags${arch_flags:+ $arch_flags}"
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

  if setup_zig_lld_linker "$t" "$zig_linker"; then
    RUSTFLAGS="$base_flags -Clink-self-contained=no -Clinker=$zig_linker"
    case "$t" in
      *-musl*) RUSTFLAGS="$RUSTFLAGS -Crelocation-model=static -Ctarget-feature=+crt-static" ;;
    esac
  else
    RUSTFLAGS="$base_flags"
    case "$t" in
      *-musl*) RUSTFLAGS="$RUSTFLAGS $musl_flags" ;;
    esac
  fi
  RUSTFLAGS="$RUSTFLAGS${arch_flags:+ $arch_flags}"
  export RUSTFLAGS
  pkg_args=()
  if [ -n "$package" ]; then
    pkg_args=(-p "$package")
  fi
  cargo +nightly build \
    --target-dir "$target_dir" \
    --locked \
    -Z build-std=std,panic_abort \
    -Z build-std-features=optimize_for_size \
    --target "$t" --release "${pkg_args[@]}"
  bin="$target_dir/$t/release/$bin_name"
  case "$t" in
    mips*) strip_mips_sections "$bin" ;;
  esac
  printf '%s  %s bytes\n' "$t" "$(stat -c%s "$bin")"
done
