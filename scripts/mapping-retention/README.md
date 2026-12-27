# Page lifetimes in the OSTADIX inference compiler

This experiment derives one placement of file-residency hints from the actual transfers made by the synchronous CPU loader. No list of timings, measured latencies, peaks, progress percentages or tuning policies enters the pass. The memory and latency targets are used only to judge the result. The existing sizing interface remains available separately.

## Pixel 10 Pro

The standalone SmolDerive.O document contains the compiler output, native adapter and test controller. It requires the existing SmolLab model and static libraries, clang++, Node.js and Python. Use the same Termux user and launch context as the earlier CPU 5 experiment.

```sh
cd ~/downloads
~/bin/o-bench SmolDerive.O
```

The optional prefix `SMOL_PROBE=1` stops after the load trace, derivation and correctness pair. Repeat without it to score the same locked output. `SMOL_BLOCKS=2` caps each invocation at two new four-worker groups. Repeat the command to resume after a thermal or placement stop. `SMOL_SERIES=rep2` isolates a new series. `SMOL_STATUS=1 O SmolDerive.O` only inspects checkpoint counts.

The default locations are `~/OSTADIX-SmolLab` for the GGUF and `~/ostadix-voice/runtime/llama-cpp` for the backend. SMOL_LAB and LLAMA_ROOT can override these. The Android run checks the same library digests as the prior study. Sources, the new executable, schedule and logs remain in separate private session directories under `~/.local/state/ostadix/inference-retention`. The default series directory is `smol-derive-main-cpu5`. No compiler installation, model edit, global page cache operation, or new system policy is required.

## Derivation

1. The Rust compiler imports the existing Generate.O source through OIR and checks the closed greedy consumer. It rejects escaping scores, state exports, unknown operations, invalid shapes and changed output requirements. The approved consumer fixes the token count. Model size, prompt data, worker sources and artifact hashes bind this profile to the local runner.
2. The compiler accepts transfer facts directly or emits a WebAssembly version of the same Rust page analysis for late binding on the target. The module has no imports. Node only moves checked values between JSON and linear memory. The Pixel needs neither Cargo nor another installed compiler frontend.
3. The target adapter records one untimed sequence for scheduling. Kind 1 is a completed synchronous copy from a read-only model mapping to separate storage. Kind 2 is a possible borrow, meaning the runtime may keep accessing the original bytes. The pinned CPU backend and the synchronous copy interface are trusted assumptions. This is a backend-specific contract, not inference of arbitrary C++ pointer semantics. The loader callback checks event coverage. Its percentage does not choose when to release memory.
4. For each file page, the compiler unions all recorded copy intervals. A page must be completely covered. A single borrowed byte anywhere in the trace excludes the page. For each remaining page, the legal release is immediately after the maximum event index of its intersecting copies. Adjacent pages with the same last consumer share an instruction. A partial final page, uncovered padding and all borrowed regions remain untouched. No eligible pages produces an empty plan.
5. The native replay validates the whole schedule against the recorded trace, checks each current transfer against its expected type, offset and length, and checks mapping permissions, device, inode and offset before each MADV_DONTNEED. A later mismatch invalidates the entire worker. Advice already made on that worker is not rolled back. Model bytes remain available. No unmapping or deletion occurs. This requires the immutable checkpoint and the supported synchronous CPU path.
6. The controller locks the plan before the correctness pair or timing comparisons. It reports hinted byte counts separately from measured peak resident set size. The amount actually saved can differ because of nonresident pages, reuse, shared file cache or a peak that occurs earlier. If all pages are protected, the smoke pair still checks replay and the scoring loop is skipped.

## Example

At 4096 bytes per page, transfer 0 copies bytes [0,8192) and transfer 1 reads [4096,8192) into separate storage. The first page is eligible after transfer 0 and the second after transfer 1. A later direct reference to even one byte of the second page removes its release entirely. Reordering the copies changes the placement without changing compiler options.

## Validation

The experiment keeps the original default buffers, one CPU, 32 generated tokens and the verified model. The unmodified loading mode serves as control. The new mode includes schedule validation and advice overhead. The 48 scored processes are arranged in 12 order-reversed groups of four, four groups per prompt length. Prompt lengths are 38, 119 and 291 tokens. The separate smoke pair is excluded. Tokens and hashes of full FP32 logits must match for every tested prompt. Placement checks sample the worker's mask approximately every 64 ms. They cannot detect every brief migration.

The group is the statistical unit. The target is a one-sided 95% lower bound of at least 130 MiB on mean paired peak RSS savings. The upper one-sided 95% latency ratio must be at most 1 for prefill, decode and their sum. A second decision also checks setup, time through the first unprimed token and initial decode. Ratios use paired log times. Results can remain inconclusive under true parity. Serial dependence, repeated prompts and thermal drift limit inference. No policy is installed automatically.

## Build from the compiler tree

Use the pinned checkout and patch in the accompanying source package. The portable path requires rustc with wasm32-wasip1 installed. The native trace path does not require WebAssembly. From the source root use

```sh
cargo build --locked -p ostadix --bin olangc
python3 scripts/mapping-retention/test_compiler.py
python3 scripts/mapping-retention/pack.py
```

The last command writes target/SmolDerive.O. To run native analysis directly, add a trace object to facts.json in a separate input file. Its fields are page_size and events. Events are ordered triples of kind, byte offset and byte length. Use this invocation with the new file.

```sh
target/debug/olangc scripts/inference-retention/Generate.O --mapping-retention trace-facts.json
```

The portable command takes the facts without the trace and adds `--emit-mapping-pass`. The output includes wasm_hex, pass_sha256, pass_source_sha256 and source identities. One profile supports up to 4096 transfers and 131072 full pages. The model adapter also bounds schedule size. Unsupported input fails closed. A different model, mutable weights, GPU transfers, asynchronous copying, lazy tensor initialization or a changed loader require separate qualification.
