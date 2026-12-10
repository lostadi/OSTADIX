#!/usr/bin/env bash
# Build a compartment image from C sources.
# Usage: build.sh MODE OUT_DIR SOURCE.c...   (MODE: sfi or plain)
# Produces OUT_DIR/image.elf, image.bin and symbols.txt.  In sfi mode every
# compiled file goes through sfi_rewrite.py; sfi_verify.py then checks the
# linked image, and the build fails if verification fails.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:?sfi or plain}"; OUT="${2:?output directory}"; shift 2
BASE=0x200000000000
CFLAGS=(-O2 -masm=intel -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns
  -ffixed-r14 -ffixed-r15 -fno-jump-tables -mno-red-zone -mgeneral-regs-only
  -fno-stack-protector -fcf-protection=none -fpie -fvisibility=hidden
  -fno-omit-frame-pointer -fno-asynchronous-unwind-tables -fno-exceptions -fno-ipa-ra)
mkdir -p "$OUT"
objects=("$OUT/gate.o")
gcc -c "$HERE/gate.S" -o "$OUT/gate.o"
for source in "$@"; do
  name="$(basename "${source%.c}")"
  gcc "${CFLAGS[@]}" -S "$source" -o "$OUT/$name.s"
  if [[ "$MODE" == sfi ]]; then
    python3 "$HERE/sfi_rewrite.py" "$OUT/$name.s" "$OUT/$name.sfi.s"
    as "$OUT/$name.sfi.s" -o "$OUT/$name.o"
  else
    as "$OUT/$name.s" -o "$OUT/$name.o"
  fi
  objects+=("$OUT/$name.o")
done
ld -static -nostdlib --no-relax -z noexecstack --defsym=COMPART_BASE=$BASE \
  -T "$HERE/compart.ld" -o "$OUT/image.elf" "${objects[@]}"
if [[ "$MODE" == sfi ]]; then
  # The loader's image bytes and addresses come only from the verifier.
  python3 "$HERE/sfi_verify.py" "$OUT/image.elf" --symbols "$OUT/symbols.txt" --image "$OUT/image.bin"
else
  objcopy -O binary "$OUT/image.elf" "$OUT/image.bin"
  nm "$OUT/image.elf" > "$OUT/symbols.txt"
fi
