# Fenced weight residency on Apple silicon

This experiment tests whether removing clean file pages after their last read in one forward graph lowers physical memory use at a fixed generation speed. It adds an opt-in Rust API to OSTADIX and a disposable Metal adapter. Production execution defaults are unchanged.

## Native pass

`HGraph::optimize_weight_residency` imports each submitted evaluation as a transient HGraph. The operation order forms a chain of structural barriers. Identical immutable tensor spans share nodes. The incidence relation gives each span its final reader. An interval sweep takes the maximum reader across overlapping views of a page, including views with different offsets and sizes. Work scales with the number of spans and operations, independent of total file size. Only whole pages are eligible. Output rows permit cache advice after a completion fence. No row permits unmapping, modifying data or invalidating addresses.

`HGraph::weight_staging_windows` computes the full set of staging boundaries, then marks a suffix of pages to leave cached in release order. It never pins the suffix. The 512 MiB setting is a grouping threshold. A single operation may cause an overshoot. The 32 GiB reuse target is an experiment parameter. The compiler derives the ranges and operations. It does not infer an optimal size or guarantee a physical memory limit.

The example executable reads a WeightTrace JSON on stdin. Each output row contains five decimal integers, the zero-based last completed operation, shard index, offset, span length and prefix length eligible for cache invalidation. The adapter consumes every row for that operation. The graph and plan files are saved separately for each forward pass. No cached plan from a prior graph is replayed.

## Metal implementation

A large mapped Metal buffer can keep the underlying file resident. This adapter replaces whole-shard GPU bindings with temporary, shared Metal buffers per tensor. The model's read-only virtual mappings remain valid. The CPU performs file reads and orchestration. Metal executes the transformer layers and output projection. A buffer dictionary owns references until synchronized completion. The code refuses an individual tensor above 1 GiB or live staging above 2 GiB. It supports the pinned inference path on one GPU and one sequence. It does not support training, mutable weights, concurrent execution, or general user-submitted models.

- The **direct** control runs HGraph with the same Metal staging, grouping, fences and native planning overhead. macOS manages the file cache normally.
- The **scheduled** arm also calls `msync(MS_SYNC | MS_INVALIDATE)` for eligible ranges on a separate read-only mapping of the same files, after the callback observes completion. It preserves the same weights, inference arithmetic and sampling.
- A **reference** mode is restricted to small model files. It uses ordinary mapped Metal buffers with no staging or HGraph callbacks. The small-model check compares complete score rows across all three modes.

The paired comparison isolates file-cache release for a model larger than physical memory. It cannot establish parity with an unmodified, fully resident Metal implementation. Any speed advantage can depend on the storage device, free memory and access pattern.

## Reproduction

Use a clean OSTADIX checkout containing the patch, a native M1 Max with 64 GiB and 16 KiB pages, macOS development tools, Rust 1.93.1 or newer, Python 3.11+, CMake and Git. The setup script fetches a pinned llama.cpp revision and changes that private copy only. Run the following from the root of the checkout. The optional small test also requires llama-gguf-split on PATH.

```bash
set -e
cargo test --locked -p ostadix-api --lib hgraph::
repo="$PWD"
lab="$(mktemp -d "$HOME/metal-weights.XXXXXXXX")"
cd "$lab"
bash "$repo/scripts/metal-weight-windows/setup.sh"
bash run/smoke.sh
```

Obtain the model under its applicable terms. Dedicate an empty local directory on a large volume to this test. The two files total 73,219,626,880 bytes. The download script checks the pinned SHA-256 values and supports resuming interrupted transfers. Do not let other processes use these files during a run. The supervisor explicitly drops cached pages of these files only before each worker.

```bash
export MODELS="/path/to/private/empty/directory"
runner="$PWD/run"
(cd "$MODELS" && python3 -Bu "$runner/download.py")
caffeinate -i python3 -Bu run/series.py "$MODELS" pilot --pairs 1 --steps 2 --keep-gib 32
python3 -B run/compare.py pilot
```

Each output directory must be new. The pilot makes one prefill prediction and one additional token per arm. Always compare byte hashes over all 32,768 FP32 scores per step. For a fixed-policy confirmation, predeclare a new output directory, at least six pairs and a longer generation budget. The harness alternates order, starts fresh workers and includes planning, copies, synchronization and page advice in step times. Model loading, cold reset, logs, score export and the final telemetry hold are outside the step times. Each dense pass can read tens of gigabytes. Check the pilot's runtime before planning a long series.

The supervisor requires AC power, a quiet model host, normal memory pressure and internal disk headroom. It stops on excessive swap growth or footprint, lost power, low disk space or timeout. Sampling cannot exclude short excursions. Do not unplug the drive. Model files, telemetry and source stay local. The download script needs network access. The inference workers run offline.

## Interpreting the evidence

Use `record.json` and the raw records in each worker directory. `steps.jsonl` records cumulative GPU completion checks and the actual tensor bytes staged. Completion checks can observe the same buffer again. They are not unique GPU commands. The worker rejects silent CPU-only fallback. The separate `mac_meter` observer samples process and host counters about twice per second, with a non-atomic sweep of all file pages about every five seconds. See the meter notes for counter definitions.

Report the maximum observed checkpoint residency, whole-host occupied RAM, process footprint, RSS, I/O, compression, pressure and swap separately. These numbers overlap. Never add them. File-cache changes may be offset by other workloads taking the available space. A single result cannot demonstrate a minimum memory requirement.

The one-sided 95% upper confidence bound for each scheduled/direct time ratio must be at most 1 for prefill, decode per token and total inference. At least six pairs in balanced order are required for the speed check. A positive physical saving requires its own lower confidence bound above zero. A selected policy needs independent confirmation. Observations from a single pair are descriptive only.

## Sources

- [Mistral Large 2](https://mistral.ai/news/mistral-large-2407/)
- [Pinned Q4_K_M shards](https://huggingface.co/bartowski/Mistral-Large-Instruct-2407-GGUF/tree/948e70cf583002c3b3218d88be46fcb960b7d661/Mistral-Large-Instruct-2407-Q4_K_M)
- [llama.cpp source](https://github.com/ggml-org/llama.cpp/tree/254b177307b14d055bbe4c050c9c441a1e06d8a4)
- [Darwin memory mapping implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_mman.c)
