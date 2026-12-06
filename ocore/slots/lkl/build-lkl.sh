#!/usr/bin/env bash
# Fetch the pinned Linux Kernel Library commit and build lkl.o for the
# OKernel Linux slot. Linux is fetched, never vendored into this repository.
# Usage: build-lkl.sh WORK_DIR   (prints the path of lkl.o on success)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${1:?work directory}"
LKL_URL="https://github.com/lkl/linux.git"
LKL_COMMIT="6dd755005eda18a701356850d3085f14ed79b211"
CONFIG_SHA256="61b4be414da7b73959eb00627abc74efca0be5bc9d28a0b82eb133f6334e8d5b"
# Kernel-safe code generation: O-core does not enable SSE state, and ring-0
# code must not rely on the red zone.
CC=${CC:-gcc}
target=$("$CC" -dumpmachine)
version_args=()
case "$target" in
  x86_64-*) KCFLAGS="-mno-red-zone -mgeneral-regs-only -fno-stack-protector"; KAFLAGS="" ;;
  riscv64-*) KAFLAGS="-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany -mno-relax"
             KCFLAGS="$KAFLAGS -fno-stack-protector"; version_args=(LOCALVERSION=+) ;;
  *) echo "unsupported Linux slot target: $target" >&2; exit 1 ;;
esac

echo "$CONFIG_SHA256  $HERE/lkl.config" | sha256sum -c --quiet
mkdir -p "$WORK"
SRC="$WORK/lkl"
if [[ ! -e "$SRC/.git" ]]; then
  git init -q "$SRC"
  git -C "$SRC" remote add origin "$LKL_URL"
fi
if [[ "$(git -C "$SRC" rev-parse -q --verify HEAD 2>/dev/null)" != "$LKL_COMMIT" ]]; then
  git -C "$SRC" fetch -q --depth 1 origin "$LKL_COMMIT"
  git -C "$SRC" checkout -q --detach "$LKL_COMMIT"
fi
[[ "$(git -C "$SRC" rev-parse HEAD)" == "$LKL_COMMIT" ]]
cp "$HERE/lkl.config" "$SRC/.config"
if [[ $target == riscv64-* ]]; then
  "$SRC/scripts/config" --file "$SRC/.config" --set-str OUTPUT_FORMAT elf64-littleriscv
fi
make -C "$SRC" -s ARCH=lkl CC="$CC" olddefconfig
if [[ $target == x86_64-* ]]; then
  cmp -s "$HERE/lkl.config" "$SRC/.config" || { echo "error: pinned config drifted under olddefconfig" >&2; exit 1; }
else
  for setting in 'CONFIG_OUTPUT_FORMAT="elf64-littleriscv"' 'CONFIG_64BIT=y' '# CONFIG_MMU is not set' 'CONFIG_LKL_HOST_MEMCPY=y'; do
    grep -Fxq "$setting" "$SRC/.config" || { echo "missing RV64 config: $setting" >&2; exit 1; }
  done
fi
# Rebuild from clean whenever the code-generation flags change.
STAMP="$SRC/.okslot-kcflags"
if [[ "$(cat "$STAMP" 2>/dev/null)" != "$KCFLAGS" ]]; then
  make -C "$SRC" -s ARCH=lkl clean
fi
make -C "$SRC" -s ARCH=lkl CC="$CC" -j"${JOBS:-$(nproc)}" "${version_args[@]}" KCFLAGS="$KCFLAGS" KAFLAGS="$KAFLAGS" >/dev/null
printf '%s' "$KCFLAGS" >"$STAMP"
OBJ="$SRC/lkl.o"
# The object must contain no vector-register use and need nothing from
# outside except the two helpers the slot supplies.
if [[ $target == riscv64-* ]]; then
  attributes=$(LC_ALL=C readelf -A "$OBJ")
  header=$(LC_ALL=C readelf -h "$OBJ")
  if [[ $header != *RISC-V* || $header != *soft-float\ ABI* ||
        $attributes != *Tag_RISCV_arch:* || $attributes =~ _[fdqv][0-9] ]]; then
    echo "error: expected RV64 integer-only Linux slot with soft-float ABI" >&2; exit 1
  fi
else
  DISASM="$WORK/lkl.objdump"
  objdump -d "$OBJ" >"$DISASM"
  if grep -qE '%([xyz]mm[0-9]|k[0-7]\b)' "$DISASM"; then
    echo "error: lkl.o uses vector registers" >&2; exit 1
  fi
  rm -f "$DISASM"
fi
undefined="$(nm -u "$OBJ" | awk '{print $2}' | sort | tr '\n' ' ')"
if [[ "$undefined" != "_GLOBAL_OFFSET_TABLE_ lkl_bug lkl_printf " && ! ( $target == riscv64-* && "$undefined" == "lkl_bug lkl_printf " ) ]]; then
  echo "error: unexpected undefined symbols in lkl.o: $undefined" >&2; exit 1
fi
echo "$OBJ"
