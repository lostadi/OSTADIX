#!/usr/bin/env bash
# One-step, unattended setup of the foreign components OKernel uses, on this
# machine. Nothing foreign is stored in the repository; everything is fetched
# from its upstream package source at a pinned, verified version.
#
#   1. fetch the complete source of Linux (LKL, pinned commit) and, with a
#      carrier, of every Debian package in it (signed indexes, SHA-256 checked)
#   2. build the Linux slot library (lkl.o) from that pinned commit
#   3. run the Linux slot gate (Linux boots on the slot and answers syscalls)
#
# Usage: okernel-setup.sh WORK_DIR [CARRIER_JSON DEBIAN_KEYRING]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${1:?work directory}"
CARRIER="${2:-}"
KEYRING="${3:-}"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"

echo "== 1/3 fetching sources into $WORK/sources"
if [[ -n "$CARRIER" ]]; then
  [[ -n "$KEYRING" ]] || { echo "error: a carrier needs the Debian keyring" >&2; exit 2; }
  python3 "$ROOT/scripts/okernel_fetch_sources.py" --output "$WORK/sources" \
    --carrier "$CARRIER" --keyring "$KEYRING"
else
  python3 "$ROOT/scripts/okernel_fetch_sources.py" --output "$WORK/sources"
fi

echo "== 2/3 + 3/3 building the Linux slot and running its gate"
"$ROOT/ocore/slots/lkl/run-hosted-gate.sh" "$WORK/slot"

echo "OKernel setup complete: sources in $WORK/sources (see SOURCES.json), slot in $WORK/slot"
