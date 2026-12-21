#!/bin/bash
# Original mapped Metal, staged no release and staged with release.
set -euo pipefail
here=$PWD
mkdir smoke4
cd smoke4
curl -fsSL https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/resolve/09816acd5d99df7be770d85ea30822623dab342c/SmolLM2-135M-Instruct-Q4_K_M.gguf -o q4.gguf
echo "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d  q4.gguf" | shasum -a 256 -c -
llama-gguf-split --split-max-tensors 160 q4.gguf split
for a in reference direct scheduled; do
    mkdir "$a"
    ( cd "$a" && "$here"/gpu_worker "$a" "$here"/src/target/debug/examples/hgraph_weight_plan \
        33554432 16777216 8 5 '[INST] What is the capital of France? [/INST]' \
        "$here"/smoke4/split*.gguf >out 2>err )
    grep 'offloaded 31/31 layers to GPU' "$a/err"
    test "$(wc -c <"$a/scores.bin")" -eq 983040
    cmp reference/scores.bin "$a/scores.bin"
done
shasum -a 256 */scores.bin
