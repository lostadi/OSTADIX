#!/bin/bash
# Invoke from a new private directory on Apple silicon.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
source_root=$(cd "$here/../.." && pwd)
test -f "$source_root/crates/ostadix-api/src/hgraph/weight_windows.rs"
test "$(uname -sm)" = 'Darwin arm64'
test ! -e src && test ! -e llama && test ! -e run && test ! -e meters || exit 2
cp -R "$here/run" "$here/meters" .
mkdir -p src
# Cargo.lock and all source files are from the same checkout.
ln -s "$source_root"/crates src/crates
CARGO_TARGET_DIR="$PWD/src/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  cargo build --locked --manifest-path "$source_root/Cargo.toml" -p ostadix-api --example hgraph_weight_plan --example hgraph_auto_plan
revision=254b177307b14d055bbe4c050c9c441a1e06d8a4
git init -q llama
git -C llama fetch --depth 1 https://github.com/ggml-org/llama.cpp.git "$revision"
git -C llama checkout --detach FETCH_HEAD
test "$(git -C llama rev-parse HEAD)" = "$revision"
python3 -B run/adapt.py llama
cmake -S llama -B metal -DGGML_METAL=ON -DGGML_METAL_EMBED_LIBRARY=ON \
 -DGGML_BLAS=OFF -DGGML_OPENMP=OFF -DLLAMA_BUILD_COMMON=OFF \
 -DLLAMA_BUILD_TOOLS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
 -DLLAMA_BUILD_SERVER=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_BUILD_TYPE=Release
bash run/link.sh
ln -s ../mac_meter meters/mac_meter
python3 -B meters/check_meter.py
python3 -B -m unittest discover -s run
