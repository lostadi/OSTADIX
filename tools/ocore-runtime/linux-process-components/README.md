# Original musl process components

These recipes select the unchanged `src/unistd/getuid.c` and `src/exit/_Exit.c`
from musl 1.2.5 commit `0784374d561435f7c787a555aeab8ede699ed298`.
`olangc` owns source capture, the original Makefile invocation, import,
independent verification, object emission and detached fresh source-group
readmission. The pinned helper evaluates the original complete `LIBC_OBJS`
list and requires both selected targets exactly once. It does not rewrite the
implementations, headers or inline assembly. Original compiler objects are
reference products; they are not O-core-lowered implementations.

## Compare the original components on Linux

Start with `o musl-process --help` or
`ostadix-mcp-client --find "musl getuid"`. The command builds both
selected units with their original Makefile, checks the captured LLVM
against the reopened source group, then compares the reference and
O-core products in child processes. Only run trusted checkouts and tools.
The children use the host Linux kernel. Foreign binaries run through
QEMU user mode.

Use a full OSTADIX Git checkout for the historical compiler, Python 3.11
or later with assertions enabled, GNU Make, Rust 1.97.1, the LLVM 22.1.6
SDK with Clang and LLD, and QEMU user binaries for the two foreign targets.
The tested host was x86-64 Linux. Set `MUSL` to the clean Git checkout at
the revision above, `LLVM_BIN` to the SDK's bin directory and `QEMU_BIN`
to the directory containing `qemu-aarch64` and `qemu-riscv64`. Make sure
the SDK shared libraries are on the loader path.

Build the two compiler versions in separate directories. Keep `RUN`
outside both source trees. The old compiler is the negative control for
the typed range attribute.

```bash
RUN=$(mktemp -d)
OLD=51a3602ce2fad38f64661174d45293d89446fa99
git worktree add --detach "$RUN/previous" "$OLD"
cargo +1.97.1 build --locked --manifest-path "$RUN/previous/Cargo.toml" \
  --target-dir "$RUN/before" --bin ocorec
cargo +1.97.1 build --locked --target-dir "$RUN/current" \
  --bin ocorec --bin olangc --bin o-cli
PREVIOUS="$RUN/before/debug/ocorec"
RUST=$(rustc +1.97.1 --print sysroot)
export O_LANG_ROOT="$PWD"
ARGS=(--source "$MUSL" --bin-dir "$RUN/current/debug"
      --llvm-bin "$LLVM_BIN" --rust-bin "$RUST/bin" --qemu-bin "$QEMU_BIN"
      --llvm-library "$RUST/lib/libLLVM.so.22.1-rust-1.97.1-stable"
      --previous-ocorec "$PREVIOUS"
      --previous-sha256 "$(sha256sum "$PREVIOUS" | cut -d' ' -f1)")
"$RUN/current/debug/o-cli" musl-process "${ARGS[@]}" --output "$RUN/local" --json
```

For an installed CLI and server from the same revision, pass the same
arguments in a background MCP job. Keep the returned job ID. Look at the
job status before exporting to a new log directory.

```bash
ostadix-mcp-client --compact --background --cli musl-process \
  "${ARGS[@]}" --output "$RUN/agent" --json
ostadix-mcp-client --compact --job-status "$JOB_ID" --wait-ms 10000
ostadix-mcp-client --compact --job-export "$JOB_ID" "$RUN/logs"
```

Open `process.json` under the chosen output directory. It lists each
target, compiler output, readmission, required Linux calls and test log.
An unsuccessful check leaves `FAILED` and any available diagnostics.
A missing tool, changed input, skipped test or new target without
comparison coverage keeps the check incomplete.

`COMPONENT_MATCH` in the [recorded comparison](../validation/musl-process-20261231.json)
covers the two functions. Each independent single-unit build of
`getuid` must reproduce both objects from the two-unit build. The check
also runs the original `_Exit` at ten status values per target and uses
a deliberately returning substitute to test the observation. Separate
authored fixtures cover the syscall register forms and floating-point
environment. The old compiler must reject the original `_Exit` range
attribute. The historical `getuid` record differs by one pinned debug
provenance line from commit `74e7322d`. Every other byte must match.

## Scope and earlier results

The declared component has two source units and its original generated-header
and build dependencies. It is not a whole-musl, CRT, startup, dynamic-loader,
complete Linux provider or arbitrary-application closure. Static Linux syscall
requirements remain on the emitted USER objects. They must be linked into a
separate user ELF with those mandatory notes retained and an explicitly
qualified provider; zero undefined symbols does not close that boundary.

All three recipes use their actual original target/header ABI: x86-64,
AArch64 and RV64GC. Their source syscall sets are respectively getuid 102,
exit 60 and exit_group 231; or getuid 174, exit 93 and exit_group 94. Every
getuid site has zero arguments and each exit site one argument. `_Exit(int)`
retains the original call of exit_group followed by the infinite exit fallback.
No syscall number translation, handwritten replacement or supplied original
binary establishes component lowering.

The optimized original `_Exit` exposes a typed LLVM argument range
attribute not admitted by the earlier enum-only source witness. A separately
staged typed-range compiler candidate now passes complete original two-unit
source import and detached fresh readmission on all three actual ISAs. That original
O2 input and failed two-unit source receipt are retained. The old group remains
incomplete; the newer candidate groups bind the unchanged optimized attribute
through a versioned typed witness and independent source verification. Selecting only the passing
getuid unit, stripping the range, or changing optimization is not completion.
A newer compiler must qualify the entire two-unit recipe and fresh readmission
on each actual ISA. Runtime/platform completeness flags remain false until
those separate obligations are satisfied.
