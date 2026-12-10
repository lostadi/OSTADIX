#!/usr/bin/env bash
# Gate C1a: the pinned Linux library kernel (the same LKL commit and config
# as ocore/slots/lkl) compiles through the compartment rewriter, links into a
# compartment image, and the whole image passes sfi_verify.py.
# Usage: build-verify.sh WORK_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPART="$(dirname "$HERE")"
SLOT="$(cd "$COMPART/../slots/lkl" && pwd)"
WORK="${1:?work directory}"
LKL_URL="https://github.com/lkl/linux.git"
LKL_COMMIT="$(sed -n 's/^LKL_COMMIT="\(.*\)"$/\1/p' "$SLOT/build-lkl.sh")"
CONFIG_SHA256="$(sed -n 's/^CONFIG_SHA256="\(.*\)"$/\1/p' "$SLOT/build-lkl.sh")"
KCFLAGS="-mno-red-zone -mgeneral-regs-only -fno-stack-protector"
echo "$CONFIG_SHA256  $SLOT/lkl.config" | sha256sum -c --quiet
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
cp "$SLOT/lkl.config" "$SRC/.config"
make -C "$SRC" -s ARCH=lkl olddefconfig
cmp -s "$SLOT/lkl.config" "$SRC/.config" || { echo "error: pinned config drifted" >&2; exit 1; }
build() { make -C "$SRC" -s ARCH=lkl -j"$(nproc)" CC="$COMPART/sfi-cc" KCFLAGS="$KCFLAGS" >>"$WORK/build.log" 2>&1; }
: >"$WORK/build.log"
# kbuild cannot see changes inside the wrapper or the rewriter: rebuild from
# clean whenever either changes.
STAMP="$SRC/.compart-tools"
tools="$(cat "$COMPART/sfi-cc" "$COMPART/sfi_rewrite.py" | sha256sum | cut -d' ' -f1)"
if [[ "$(cat "$STAMP" 2>/dev/null)" != "$tools" ]]; then
  make -C "$SRC" -s ARCH=lkl clean
fi
build
printf '%s' "$tools" >"$STAMP"
# LKL's generated linker script aligns code groups and pads them with
# multi-byte nops that can straddle a bundle; pad code with int3 instead.
LDS="$SRC/arch/lkl/kernel/vmlinux.lds"
python3 - "$LDS" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
start = text.index(" .text :")
# Idempotent: kbuild keeps an already patched script when nothing changed.
end = text.index("\n }", start)
if not text.startswith("\n } =0xcccccccc", end):
    if not text.startswith("\n }\n", end):
        sys.exit("vmlinux.lds: unexpected end of the .text output section")
    text = text[:end] + "\n } =0xcccccccc\n" + text[end + 4:]
open(path, "w").write(text)
PY
rm -f "$SRC/vmlinux" "$SRC/lkl.o"
build
OUT="$WORK/image"
mkdir -p "$OUT"
gcc -c "$COMPART/gate.S" -o "$OUT/gate.o"
gcc -O2 -S -masm=intel -ffreestanding -ffixed-r14 -ffixed-r15 -fno-jump-tables -mno-red-zone \
  -mgeneral-regs-only -fcf-protection=none -fpie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ipa-ra \
  "$HERE/stubs.c" -o "$OUT/stubs.s"
python3 "$COMPART/sfi_rewrite.py" "$OUT/stubs.s" "$OUT/stubs.sfi.s"
as "$OUT/stubs.sfi.s" -o "$OUT/stubs.o"
ld -static -nostdlib --no-relax -z noexecstack --defsym=COMPART_BASE=0x200000000000 \
  -T "$COMPART/compart.ld" -o "$OUT/lkl-image.elf" "$OUT/gate.o" "$SRC/lkl.o" "$OUT/stubs.o"
undefined="$(nm -u "$SRC/lkl.o" | awk '{print $2}' | sort | tr '\n' ' ')"
[[ "$undefined" == "_GLOBAL_OFFSET_TABLE_ lkl_bug lkl_printf " ]] || { echo "unexpected undefined symbols: $undefined" >&2; exit 1; }
python3 "$COMPART/sfi_verify.py" "$OUT/lkl-image.elf"
echo "Gate C1a (LKL compiles and verifies as a compartment): PASS"
