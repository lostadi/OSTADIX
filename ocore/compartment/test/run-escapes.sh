#!/usr/bin/env bash
# Every program in test/escapes/ escapes or bends the compartment ABI; each
# must assemble, link, and be REJECTED by sfi_verify.py. A control program
# built the same way must PASS, so a rejection is not a build artifact.
# Usage: run-escapes.sh WORK_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPART="$(dirname "$HERE")"
W="${1:?work directory}"
mkdir -p "$W"
gcc -c "$COMPART/gate.S" -o "$W/gate.o"
link() {
  as --64 "$1" -o "$W/$2.o"
  # An escape may come with a hostile extra link input (NAME.ld).
  local extra=()
  [[ -f "${1%.s}.ld" ]] && extra=("${1%.s}.ld")
  ld -static -nostdlib --no-relax -z noexecstack --defsym=COMPART_BASE=0x200000000000 \
    -T "$COMPART/compart.ld" -o "$W/$2.elf" "$W/gate.o" "$W/$2.o" "${extra[@]}"
}
cat > "$W/control.s" <<'S'
.intel_syntax noprefix
.text
.p2align 5
f:
	mov esi, esi
	lea rsi, [r15+rsi]
	mov edi, edi
	lea rdi, [r15+rdi]
	movsq
	jmp compart_gate_write
.p2align 5
S
link "$W/control.s" control
python3 "$COMPART/sfi_verify.py" "$W/control.elf" >/dev/null || { echo "escapes: control program rejected" >&2; exit 1; }
failed=0
for source in "$HERE"/escapes/*.s; do
  name="$(basename "$source" .s)"
  link "$source" "$name"
  if python3 "$COMPART/sfi_verify.py" "$W/$name.elf" >"$W/$name.log" 2>&1; then
    echo "escape ACCEPTED: $name" >&2; failed=1
  else
    echo "rejected: $name ($(grep -m1 -v FAIL "$W/$name.log" | sed 's/^SFI VERIFY: //' | cut -c1-90))"
  fi
done
# Images that pass but carry symbols a loader must never be given.
link "$HERE/symbols/entry-mid-insn.s" entry-mid-insn
python3 "$COMPART/sfi_verify.py" "$W/entry-mid-insn.elf" --symbols "$W/entry-mid-insn.syms" >/dev/null \
  || { echo "symbols: entry-mid-insn image rejected" >&2; failed=1; }
if grep -qE " (peek|call_ptr)$" "$W/entry-mid-insn.syms" || ! grep -q " work$" "$W/entry-mid-insn.syms"; then
  echo "symbols: mid-instruction entry points reached the loader's symbol file" >&2; failed=1
else
  echo "symbols: mid-instruction entry points left out of the loader's symbol file"
fi
link "$HERE/symbols/absolute-entry.s" absolute-entry
python3 "$COMPART/sfi_verify.py" "$W/absolute-entry.elf" --symbols "$W/absolute-entry.syms" >/dev/null \
  || { echo "symbols: absolute-entry image rejected" >&2; failed=1; }
if grep -q " peek$" "$W/absolute-entry.syms" || ! grep -q " work$" "$W/absolute-entry.syms"; then
  echo "symbols: an address outside the image reached the loader's symbol file" >&2; failed=1
else
  echo "symbols: addresses outside the image left out of the loader's symbol file"
fi
[[ $failed -eq 0 ]] || exit 1
echo "escapes: all $(ls "$HERE"/escapes/*.s | wc -l) rejected; control accepted"
