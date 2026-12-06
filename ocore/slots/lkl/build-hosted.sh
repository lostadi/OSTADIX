#!/usr/bin/env bash
# Build the OKernel Linux slot self-containment harness.
# Usage: build-hosted.sh LKL_OBJECT OUTPUT_DIR
#   LKL_OBJECT: lkl.o built from the pinned LKL commit (see README.md)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LKL_OBJECT="${1:?lkl.o path}"
OUT="${2:?output directory}"
CC="${CC:-gcc}"
mkdir -p "$OUT"
link_flags=()
case "$("$CC" -dumpmachine)" in
  x86_64-*) ARCH_FLAGS=(-mno-red-zone -mgeneral-regs-only); SWITCH=okslot_switch.S ;;
  riscv64-*) ARCH_FLAGS=(-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany -mno-relax)
            SWITCH=okslot_switch_riscv64.S
            link_flags=(-Wl,-z,separate-code) ;;
  *) echo "unsupported slot compiler target: $("$CC" -dumpmachine)" >&2; exit 1 ;;
esac
CFLAGS=(-O2 -g -ffreestanding -fno-builtin -fno-stack-protector
  -fno-pic -fno-asynchronous-unwind-tables -Wall -Wextra -Werror
  "${ARCH_FLAGS[@]}"
  -Wno-unused-parameter)
"$CC" "${CFLAGS[@]}" -c "$HERE/okslot.c" -o "$OUT/okslot.o"
"$CC" "${CFLAGS[@]}" -c "$HERE/harness_hosted.c" -o "$OUT/harness_hosted.o"
"$CC" "${ARCH_FLAGS[@]}" -c "$HERE/$SWITCH" -o "$OUT/okslot_switch.o"
"$CC" "${ARCH_FLAGS[@]}" "${link_flags[@]}" -static -nostdlib -no-pie -o "$OUT/okslot-hosted" \
  "$OUT/harness_hosted.o" "$OUT/okslot.o" "$OUT/okslot_switch.o" "$LKL_OBJECT" -lgcc
echo "built $OUT/okslot-hosted"
