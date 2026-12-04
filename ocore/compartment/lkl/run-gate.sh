#!/usr/bin/env bash
# Gate C1: the OKernel Linux slot and the slotted Linux run inside one
# compiler-enforced compartment and pass the S2-hosted markers. The image is
# Linux (built through the rewriter by build-verify.sh), the slot (okslot.c),
# the harness and the context switch, all verified by sfi_verify.py. The only
# ways out are four host gates (exit, console write, clock, halt); the console
# gate refuses buffers outside the compartment.
# Usage: run-gate.sh WORK_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPART="$(dirname "$HERE")"
SLOT="$(cd "$COMPART/../slots/lkl" && pwd)"
WORK="${1:?work directory}"
"$HERE/build-verify.sh" "$WORK"
OUT="$WORK/c1"
rm -rf "$OUT"; mkdir -p "$OUT"
FLAGS=(-O2 -ffreestanding -fno-builtin -fno-stack-protector -mno-red-zone -mgeneral-regs-only
  -fno-asynchronous-unwind-tables -Wall -Wextra -Werror -Wno-unused-parameter -I"$SLOT")
"$COMPART/sfi-cc" "${FLAGS[@]}" -c "$SLOT/okslot.c" -o "$OUT/okslot.o"
"$COMPART/sfi-cc" "${FLAGS[@]}" -c "$HERE/harness.c" -o "$OUT/harness.o"
python3 "$COMPART/sfi_rewrite.py" "$HERE/switch.s" "$OUT/switch.sfi.s"
as "$OUT/switch.sfi.s" -o "$OUT/switch.o"
gcc -c "$COMPART/gate.S" -o "$OUT/gate.o"
ld -static -nostdlib --no-relax -z noexecstack --defsym=COMPART_BASE=0x200000000000 \
  -T "$COMPART/compart.ld" -o "$OUT/image.elf" \
  "$OUT/gate.o" "$OUT/switch.o" "$OUT/harness.o" "$OUT/okslot.o" "$WORK/lkl/lkl.o"
[[ -z "$(nm -u "$OUT/image.elf")" ]] || { echo "C1 FAIL: undefined symbols in the image" >&2; exit 1; }
python3 "$COMPART/sfi_verify.py" "$OUT/image.elf"
objcopy -O binary "$OUT/image.elf" "$OUT/image.bin"
nm "$OUT/image.elf" > "$OUT/symbols.txt"
gcc -O2 -Wall -static -o "$OUT/host" "$HERE/host.c"
rc=0
timeout 180 "$OUT/host" "$OUT/image.bin" "$OUT/symbols.txt" >"$OUT/run.log" 2>"$OUT/host.log" || rc=$?
[[ $rc -eq 0 ]] || { echo "C1 FAIL: compartment exited $rc" >&2; tail -20 "$OUT/run.log" "$OUT/host.log" >&2; exit 1; }
for marker in \
  'OKSLOT compartment: 36 of 40 host operations installed' \
  'Run /init as init process' \
  'okslot: lkl_start_kernel returned 0' \
  'OKSLOT compartment: forwarded uname -> Linux 6.18.0' \
  'OKSLOT compartment: forwarded getpid -> 1' \
  'OKSLOT compartment: forwarded nanosleep(2s) -> 0' \
  '[host: refused console write outside the compartment]' \
  'OKSLOT compartment: halt -> 0' \
  'OKSLOT compartment: PASS'; do
  grep -qF "$marker" "$OUT/run.log" || { echo "C1 FAIL: missing marker: $marker" >&2; tail -20 "$OUT/run.log" >&2; exit 1; }
done
grep -E '^okslot: lkl_start_kernel|^OKSLOT compartment: (forwarded|host gate)|refused' "$OUT/run.log"
tail -1 "$OUT/host.log"
echo "Gate C1 (Linux runs inside a compiler-enforced compartment): PASS"
