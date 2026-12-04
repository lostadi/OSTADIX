#!/usr/bin/env bash
# Gate S2-hosted: the OKernel Linux slot boots the pinned Linux with no libc,
# no pthreads and no signals, forwards uname/getpid, and halts cleanly.
# Usage: run-hosted-gate.sh WORK_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${1:?work directory}"
OBJ="$("$HERE/build-lkl.sh" "$WORK")"
"$HERE/build-hosted.sh" "$OBJ" "$WORK/hosted" >/dev/null
BIN="$WORK/hosted/okslot-hosted"
if [[ -n "$(nm -u "$BIN")" ]] || file "$BIN" | grep -q dynamic; then
  echo "error: harness is not a self-contained static image" >&2; exit 1
fi
LOG="$WORK/hosted/run.log"
rc=0
timeout 120 "$BIN" >"$LOG" 2>&1 || rc=$?
[[ $rc -eq 0 ]] || { echo "harness exited with $rc" >&2; tail -20 "$LOG" >&2; exit 1; }
for marker in \
  'OKSLOT hosted: 36 of 40 host operations installed' \
  'Run /init as init process' \
  'okslot: lkl_start_kernel returned 0' \
  'OKSLOT hosted: forwarded uname -> Linux 6.18.0' \
  'OKSLOT hosted: forwarded getpid -> 1' \
  'OKSLOT hosted: forwarded nanosleep(2s) -> 0' \
  'OKSLOT hosted: halt -> 0' \
  'OKSLOT hosted: PASS'; do
  grep -qF "$marker" "$LOG" || { echo "missing marker: $marker" >&2; tail -20 "$LOG" >&2; exit 1; }
done
grep -E '^okslot: lkl_start_kernel|^OKSLOT hosted: forwarded' "$LOG"
echo "OKernel Linux slot hosted gate: PASS"
