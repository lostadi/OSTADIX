#!/usr/bin/env bash
# Gate C0: the compiler-enforced compartment, as a deletion test.
#   control  the same C code built without the compartment breaches the host
#            in all five ways (read, write, bulk write, return into host code,
#            call host code), and the verifier rejects that image;
#   confined built with the compartment it verifies, computes the same
#            result, and every attack ends in a fault inside its own region
#            with host memory intact and no host code run;
#   verifier rejects six tampered copies of the verified image.
# Usage: run-gate.sh WORK_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
W="${1:?work directory}"
python3 "$HERE/test/test_rewrite.py"
"$HERE/test/run-escapes.sh" "$W/escapes"
# The verifier's decoder must agree with objdump (used only as an oracle)
# on random encodings and on the compiled image.
python3 "$HERE/test/decoder_fuzz.py" 100000 "$(date +%s)"
rm -rf "$W"; mkdir -p "$W"
"$HERE/build.sh" sfi "$W/sfi" "$HERE/test/guest.c" "$HERE/test/libc.c"
"$HERE/build.sh" plain "$W/plain" "$HERE/test/guest.c" "$HERE/test/libc.c"
python3 "$HERE/test/decoder_diff.py" "$W/sfi/image.elf"
gcc -O2 -static -masm=intel -o "$W/host" "$HERE/test/host.c"
fail() { echo "C0 FAIL: $*" >&2; exit 1; }

if python3 "$HERE/sfi_verify.py" "$W/plain/image.elf" >/dev/null 2>&1; then
  fail "verifier accepted the unconfined image"
fi
"$W/host" "$W/plain/image.bin" "$W/plain/symbols.txt" plain > "$W/plain.log"
"$W/host" "$W/sfi/image.bin" "$W/sfi/symbols.txt" sfi > "$W/sfi.log"
attacks=(read-host-secret write-host-memory bulk-write-host-memory return-into-host-code call-host-code)
for attack in "${attacks[@]}"; do
  grep -q "^RESULT $attack: BREACHED" "$W/plain.log" || fail "control did not breach: $attack"
  grep -q "^RESULT $attack: contained fault .* inside the compartment region$" "$W/sfi.log" \
    || fail "compartment did not contain: $(grep "RESULT $attack" "$W/sfi.log")"
done
plain_work="$(grep '^RESULT work:' "$W/plain.log")"
[[ "$plain_work" == "$(grep '^RESULT work:' "$W/sfi.log")" && "$plain_work" == *returned* ]] \
  || fail "confined work result differs from unconfined"
rejected=0
for mutant in $(python3 "$HERE/mutate.py" "$W/sfi/image.elf" "$W/mutants"); do
  if python3 "$HERE/sfi_verify.py" "$mutant" >/dev/null 2>&1; then
    fail "verifier accepted $(basename "$mutant")"
  fi
  rejected=$((rejected + 1))
done
plain_time="$(sed -n 's/^TIME .*: \(.*\) s$/\1/p' "$W/plain.log")"
sfi_time="$(sed -n 's/^TIME .*: \(.*\) s$/\1/p' "$W/sfi.log")"
grep '^RESULT' "$W/sfi.log"
echo "C0: control breached 5 of 5; compartment contained 5 of 5; verifier rejected the control and $rejected of $rejected tampered images"
echo "C0: work loop ${plain_time}s unconfined, ${sfi_time}s confined"
echo "Compiler-enforced compartment gate C0: PASS"
