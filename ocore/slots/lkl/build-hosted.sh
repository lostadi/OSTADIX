#!/usr/bin/env bash
# Build and run the OKernel Linux slot self-containment harness.
# Usage: build-hosted.sh LKL_OBJECT OUTPUT_DIR
#   LKL_OBJECT: lkl.o built from the pinned LKL commit (see README.md)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LKL_OBJECT="${1:?lkl.o path}"
OUT="${2:?output directory}"
CC="${CC:-gcc}"
mkdir -p "$OUT"
CFLAGS=(-O2 -g -ffreestanding -fno-builtin -fno-stack-protector -mno-red-zone
  -mgeneral-regs-only -fno-pic -fno-asynchronous-unwind-tables -Wall -Wextra -Werror
  -Wno-unused-parameter)
"$CC" "${CFLAGS[@]}" -c "$HERE/okslot.c" -o "$OUT/okslot.o"
"$CC" "${CFLAGS[@]}" -c "$HERE/harness_hosted.c" -o "$OUT/harness_hosted.o"
"$CC" -c "$HERE/okslot_switch.S" -o "$OUT/okslot_switch.o"
"$CC" -static -nostdlib -no-pie -o "$OUT/okslot-hosted" \
  "$OUT/harness_hosted.o" "$OUT/okslot.o" "$OUT/okslot_switch.o" "$LKL_OBJECT" -lgcc
echo "built $OUT/okslot-hosted"
