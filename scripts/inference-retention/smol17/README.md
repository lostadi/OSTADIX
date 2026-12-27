# HGraph inference residency on SmolLM2-1.7B

The measured workload is a single terminal call to a frozen SmolLM2-1.7B-Instruct Q8_0 model. It consumes the last prefill score row, takes the argmax and performs 31 single-token decode steps. The result contains 32 tokens, including any EOS. The implementation uses the CPU backend with FP16 keys and values. It preserves the checkpoint, arithmetic precision and selection procedure. The compiler has no authority to change global runtime settings.

## Native compiler

From the repository root, with Python 3 and the repository Rust toolchain installed, run

```bash
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 1 --bin olangc
C="$PWD/target/debug/olangc"
python3 -B scripts/inference-retention/test_compiler.py "$C"
cd scripts/inference-retention/smol17
python3 -B test_compiler17.py "$C"
python3 -B test_analyze.py
"$C" Generate.O --inference-retention facts.json > plan.json
sha256sum plan.json
```

The included facts.json is a recorded Pixel calibration fixture. The syntax importer uses isolated Python AST parsing. It never executes the input function. The Rust pass validates the OIR, execution plan and source HGraph, then checks that the result is the sole ephemeral execution region. It adds typed analysis edges to a consumed copy of the graph, follows ports back from the result, checks every mapping consumer and refuses unrecognized readers, partial lineage and ambiguous exports. The added edges never reach dispatch. A continuation or borrowed score export blocks specialization. Existing v1 inputs without mapping data retain their prior interface.

This opt-in profile supplies the meaning of model packing, prefill, score selection and greedy generation. It does not discover arbitrary foreign code semantics. The contract requires the same independently packed, immutable, read-only model. The Pixel probe checks the model fingerprint and finds mapped and repacked buffers in the backend log. File immutability throughout a run is a caller obligation. The harness also checks file identity and modification metadata. The loader requests MADV_DONTNEED only on matching readable, non-writable model mappings identified by device and inode in the fresh worker. The kernel can service later reads from the file. Advice spans may overlap, so adding their lengths would overstate memory saved.

The target is the greater of entry RSS and peak anonymous RSS plus one maximum observed packing increment. The pass predicts re-residency between samples using the fraction of model progress since the last release, and picks the latest callback before the predicted target is exceeded. A final release covers the remaining mappings. This heuristic is neither an optimality proof nor a guarantee on RSS. The input trace contains observations only. The compiler test changes the trace and checks that the release schedule changes. Untrusted mapping conditions block trimming. The controls measure the emitted plan and its components. Timing data never select the thresholds.

For this GGUF, one cached position uses 2 tensors × 2 bytes × 24 layers × 32 KV heads × 64 values = 196,608 bytes. The worker requires room for prompt plus all 32 outputs. The bound rounds upward in multiples of 256. That reserves 48, 48 and 96 MiB for the three measured prompt lengths. The 512-position C API default reserves 96 MiB. The explicitly requested 8,192-position window reserves 1,536 MiB. Reservation and measured resident memory are separate quantities. The finite-horizon plan cannot serve a continuing conversation without replanning.

## Reproduction on a separate Termux working copy

Keep completed evidence in its own directory. Use Termux private storage, Python 3, clang++ and a compatible llama.cpp checkout with the static libraries listed in build.py. The reference build used the libraries in ~/ostadix-voice/runtime/llama-cpp. Override LLAMA_ROOT if necessary. The worker needs the load_mode and n_outputs_max fields. The model download is 1,820,414,944 bytes. The pinned revision, URL and SHA-256 are in probe.py.

```bash
python3 -B get_model.py
python3 -B build.py
python3 -B probe.py
```

Run the modified compiler on the resulting facts.json and the identical Generate.O. It may run on a separate build host. Copy plan.json back and supply the SHA-256 printed by the compiler host as PLAN_SHA. Keep the CPU set unchanged. The launcher needs CPU 5, the battery temperature and capacity interfaces and access to its own /proc counters. Run in a fresh directory without a results subdirectory.

```bash
python3 -Bu run_series.py "$PLAN_SHA"
python3 -B report.py
```

If interrupted, repeat the same command from the same CPU set. Only complete four-worker groups are reused. Keep a rejected run for diagnosis. A digest mismatch requires a new experiment. Do not mix measurements from different binaries or processor groups.

## Reading the results

Each comparison uses six ABBA or BAAB groups, rotating prompts of 38, 119 and 291 tokens twice. Each fresh process pins one thread to CPU 5, performs one prefill and three warmup decodes, clears sequence memory and times a new prompt plus 31 decodes. The timer covers the native calls and greedy selection. Validation writes and hashing fall outside warm inference. All 32 full FP32 score vectors and output IDs are checked per prompt. A 512-position comparison isolates file-backed mapping release. An 8,192-position comparison combines it with bounded cache and batch dimensions. The two comparisons have different baselines and their savings cannot be added.

Peak process RSS uses the maximum of VmHWM, ru_maxrss and final VmRSS. End RSS, proportional set size (PSS), anonymous pages, file-backed pages, private dirty pages and swap are snapshots taken after decoding. They are not a breakdown of simultaneous peak RSS. A drop in mapped RSS can leave the model in the kernel page cache. These measurements do not directly identify device-wide free memory.

Time ratios divide the alternative by the reference. The one-sided 95% Student t upper bound is calculated on group-mean paired log ratios with five degrees of freedom. It assumes approximately independent groups. For strict warm success, mean peak savings must be positive and each of prefill, decode and their sum must have an upper bound at most 1. The startup check additionally tests setup and setup plus warm inference. Process time, which also includes warmup and validation I/O, is reported separately. No multiplicity adjustment is made. Repeated prompts, temperature and scheduler changes limit generalization. The consistency test is empirical and specific to these inputs.
