# Compile retention for bounded greedy generation

The Rust pass in `src/bin/olangc/inference_retention.rs` lowers a closed
single-sequence function in an OSTADIX Python block. The input program
specifies the computation. It supplies no cache size, batch size, page
advice, list of readers, or retention mask. The output is a set of candidate
worker configurations and bounds. Running the benchmark does not replace
the installed compiler or alter another application's inference settings.

## Build and run

Use the workspace toolchain and Python 3.10 or newer. The native build
expects the llama.cpp API from commit 254b177307b14d055bbe4c050c9c441a1e06d8a4,
including its load_mode and n_outputs_max fields. build.py expects clang++,
the public headers and four static CPU libraries under LLAMA_ROOT. The
default is the existing Termux build in ~/ostadix-voice/runtime/llama-cpp.
For a CPU-only rebuild, disable shared libraries, OpenMP, and dynamic
backend loading. Keep the same model, native libraries, and worker for a run.

From the OSTADIX root, on the build host or phone:

```sh
set -e
cargo build --locked --bin olangc
compiler="$PWD/target/debug/olangc"
python3 -B scripts/inference-retention/test_compiler.py "$compiler"
lab=$(mktemp -d "$HOME/smol-retention-XXXXXX")
cp scripts/inference-retention/* "$lab/"
cd "$lab"
model=SmolLM2-135M-Instruct-Q8_0.gguf
if [ -f "$HOME/OSTADIX-SmolLab/$model" ]; then
  ln -s "$HOME/OSTADIX-SmolLab/$model" "$model"
fi
python3 -B get_model.py
python3 -B build.py
python3 -B bench.py --probe > facts.json
"$compiler" Generate.O --inference-retention facts.json > plan.json
python3 -B bench.py --plan plan.json --cpu 5 --repeats 24
python3 -B report.py trial-*/result.json
```

get_model.py downloads the pinned 145 MB GGUF only if absent and verifies
its SHA-256. The model is [SmolLM2-135M-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct)
in the [Q8_0 conversion](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/tree/09816acd5d99df7be770d85ea30822623dab342c).
Select an eligible core for the entire run. CPU 5 is the intended Pixel
test. On another CPU, change the number and record the change. No perf
events, superuser, governor controls or changes to SELinux are needed.

A separate host may compile the plan from the exact probe bytes. Keep the
newline in the probe. Send the generated plan back to the worker that
produced the probe. Unrecognized metadata, changed program or worker,
unsupported shapes, and truncated inputs must fail before inference.
Restart the entire trial if the operating system changes CPU eligibility.

## Semantics and scope

Generate.O is an input for an opt-in compiler profile. The Python block
defines a function under the following worker interface. It does not load a
model when run directly. The profile fixes a fresh session, a single turn,
F16 keys and values of equal width, and a causal decoder. The compile-time
parser validates Python syntax without executing the submitted function.
The compiler uses OSTADIX's parser, OIR and HGraph construction. It admits
one ephemeral region, then checks the four operations and their data flow
in reverse. Other methods, hidden readers and data-dependent counts fail
closed. This profile does not interpret arbitrary Python or lower llama.cpp
itself to O-core.

1. The model consumes all P input tokens in one prefill call.
2. Only the last score row feeds argmax, with ties taken in vocabulary order.
3. greedy(first, N) returns the first token and exactly N further tokens,
   even if an end-of-sequence token occurs. Each additional step reads the
   complete prefix. The output limit G equals N + 1.
4. Returning just the token sequence ends the lifetime of the session.
   Returning the state conservatively keeps the entire context in the
   analysis. Returning the state or borrowed scores prevents execution by
   the token-only worker. Unsupported programs receive no substitute plan.

The worker writes at most P + G - 1 positions. Its API reserves P + G.
Round that up to a multiple of 256, the tested profile's context granularity.
Only one prompt batch of P and subsequent batches of one are required.
The compiler keeps the KV cache exact and estimates 4 × layers × KV heads ×
head width bytes per position, which is 23,040 bytes for this model.
This argument uses no approximation to attention and makes no assumption
that a past token can be evicted. It is a sufficient capacity bound for
this interface, not a global information-theoretic minimum. The separate
tensor pass can infer bit planes for later predicate reads. The forward
SmolLM2 test has no ReLU backward tape.

## Controls and interpretation

- default uses the native context/batch defaults, pinned to the same one
  thread as every other plan. window reserves the model's whole window.
  When a request cannot fit the default, use --policies window,sizes_only,specialized.
- sizes_only specializes the context, batch, microbatch and output rows.
- specialized adds a best-effort MADV_DONTNEED hint on eligible read-only
  file mappings of the exact model. The file and virtual mappings survive.
  Re-access can fault pages back in. Compare against sizes_only to isolate it.
- Each block uses the same prompt for all policies, with order rotated and
  reversed. Three prompts × eight orders × four policies give 96 fresh
  workers. Each worker warms prefill and three decode steps, clears the
  logical history, and then generates 32 tokens. Every generated token ID
  and the digest of the entire ordered FP32 score stream must match within
  a prompt. This verifies this workload, without proving equivalence on all
  inputs. Logs retain digests, not the temporary vectors.
- The native worker verifies mask and current CPU at the start, before
  warmup, on both sides of each timed step, and after generation. pixel.py
  instead reuses the earlier SmolLab ABI. A pinned controller samples the
  worker's effective affinity about every 64 ms. This can miss brief
  migrations. Only use make_runner.py with the earlier worker ABI and
  matching recorded binary digest. Generate that bundle with
  python3 -B make_runner.py plan.json PixelSmol.O.
- Peak RSS is the larger of getrusage high-water RSS and final RSS.
  Anonymous and file-backed RSS are end snapshots, not peak components.
  These are per-worker metrics. They exclude compiler, controller and
  unrelated system cache. Clean file-backed pages may remain cached.
  Median rates use subsequent tokens only. Warm totals include prompt and
  token generation, excluding loading, warmup, logging and score hashing.
- For each metric the upper bound is the exponentiated one-sided 95%
  Student-t bound on the mean paired log latency ratio. A candidate needs
  lower mean peak RSS and upper ratios no greater than one for prefill,
  decode and warm total. Setup is evaluated separately. At least six pairs
  are required. The bounds assume approximately independent log ratios
  and are per comparison. Three prompts, thermal drift, autocorrelation and
  selection among candidates limit generalization. Check a separate
  representative workload before adoption. No automatic global install.
