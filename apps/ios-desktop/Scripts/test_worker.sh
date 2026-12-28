#!/bin/sh
# Isolated host test. Never use real device or controller keys in this test.
set -eu
cd "$(dirname "$0")/.."
umask 077
WORKER_TEST_DIR=$(mktemp -d)
export WORKER_TEST_DIR
trap 'rm -rf "$WORKER_TEST_DIR"' EXIT
for name in paired other; do
    python3 Scripts/pair_worker.py issue "$WORKER_TEST_DIR/$name" 127.0.0.1
done
python3 - <<'PY'
from pathlib import Path
import os, json
d=Path(os.environ["WORKER_TEST_DIR"])
fields=json.loads((d/"paired"/"pair.json").read_text())
for key in ["ca.pem","server.pem","key.pem","client.pem","allow.txt"]:
    (d/key).write_text(fields[key])
PY
cd Engine
cargo test --locked --lib worker::test::profile_and_admission
cargo test --locked --lib worker::test::paired_round_trip -- --ignored --test-threads=1
