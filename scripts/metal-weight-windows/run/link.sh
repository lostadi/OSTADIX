#!/bin/bash
set -euo pipefail
python3 -B run/adapt.py llama
cmake --build metal --target llama -j4
xcrun clang++ -std=c++17 -O3 -Wall -Wextra -Illama/include -Illama/ggml/include run/worker.cpp metal/src/libllama.a metal/ggml/src/{libggml.a,libggml-cpu.a,libggml-base.a} metal/ggml/src/ggml-metal/libggml-metal.a -framework Foundation -framework Metal -framework MetalKit -framework Accelerate -o gpu_worker
xcrun clang++ -std=c++17 -O2 -Wall -Wextra meters/mac_meter.cpp -o mac_meter
