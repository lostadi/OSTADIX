#!/bin/bash
# Count failing runs of the configured-assembly test module for one test
# binary of the ostadix-api library.
#
# usage: measure.sh TEST_BINARY RUNS [extra libtest arguments]
#
# TMPDIR selects the temporary directory the tests share.
bin="$1"; runs="$2"; shift 2
fail=0; declare -A why
for i in $(seq 1 "$runs"); do
  out=$("$bin" ocore::driver::configured_assembly "$@" 2>&1)
  if ! grep -q "test result: ok" <<<"$out"; then
    fail=$((fail+1))
    m=$(grep -o "physical directory held/named identity differs" <<<"$out" | head -1)
    why["${m:-another assertion}"]=$(( ${why["${m:-another assertion}"]:-0} + 1 ))
  fi
done
echo "failing runs: $fail of $runs"
for k in "${!why[@]}"; do echo "  ${why[$k]} x $k"; done
