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
KCFLAGS="-mno-red-zone -mgeneral-regs-only -fno-stack-protector"

echo "$CONFIG_SHA256  $HERE/lkl.config" | sha256sum -c --quiet
mkdir -p "$WORK"
SRC="$WORK/lkl"
if [[ ! -d "$SRC/.git" ]]; then
  git init -q "$SRC"
  git -C "$SRC" remote add origin "$LKL_URL"
fi
if [[ "$(git -C "$SRC" rev-parse -q --verify HEAD 2>/dev/null)" != "$LKL_COMMIT" ]]; then
  git -C "$SRC" fetch -q --depth 1 origin "$LKL_COMMIT"
  git -C "$SRC" checkout -q --detach "$LKL_COMMIT"
fi
[[ "$(git -C "$SRC" rev-parse HEAD)" == "$LKL_COMMIT" ]]
cp "$HERE/lkl.config" "$SRC/.config"
make -C "$SRC" -s ARCH=lkl olddefconfig
cmp -s "$HERE/lkl.config" "$SRC/.config" || { echo "error: pinned config drifted under olddefconfig" >&2; exit 1; }
# Rebuild from clean whenever the code-generation flags change.
STAMP="$SRC/.okslot-kcflags"
if [[ "$(cat "$STAMP" 2>/dev/null)" != "$KCFLAGS" ]]; then
  make -C "$SRC" -s ARCH=lkl clean
fi
make -C "$SRC" -s ARCH=lkl -j"$(nproc)" KCFLAGS="$KCFLAGS" >/dev/null
printf '%s' "$KCFLAGS" >"$STAMP"
OBJ="$SRC/lkl.o"
# The object must contain no vector-register use and need nothing from
# outside except the two helpers the slot supplies.
DISASM="$WORK/lkl.objdump"
objdump -d "$OBJ" >"$DISASM"
if grep -qE '%([xyz]mm[0-9]|k[0-7]\b)' "$DISASM"; then
  echo "error: lkl.o uses vector registers" >&2; exit 1
fi
rm -f "$DISASM"
undefined="$(nm -u "$OBJ" | awk '{print $2}' | sort | tr '\n' ' ')"
if [[ "$undefined" != "_GLOBAL_OFFSET_TABLE_ lkl_bug lkl_printf " ]]; then
  echo "error: unexpected undefined symbols in lkl.o: $undefined" >&2; exit 1
fi
echo "$OBJ"
