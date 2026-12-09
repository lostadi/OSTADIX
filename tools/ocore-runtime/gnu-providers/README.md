# Original GNU provider capture

This directory prepares the exact Debian ARM64 glibc provider and retains its
original source/build failures. It also pins the original GCC source provider;
its configured libgcc/CRT build recipe remains unfinished. No helper here
qualifies provider closure, full unit inventory, or native functional identity.

`inputs.lock.json` selects the original source archives, Linux UAPI package,
Clang 19.1.7 frontend tools, and LLVM 22.1 parser library from Rust 1.97.1.
The explicit local glibc Clang backport preserves its source lineage in the
unsigned derived package. The complete header view is included in that package.
The original hardening and architecture flags remain enabled.

Print the complete input selection without network or build activity:

```sh
python3 tools/ocore-runtime/gnu-providers/run_capture.py plan
```

Run on native ARM64 Linux with the exact selected prerequisites and a separately
built, SHA-selected `olangc` and its `ocorec` sibling. Paths below are deployment parameters:

```sh
python3 tools/ocore-runtime/gnu-providers/run_capture.py run \
  --output /absolute/new-evidence-directory \
  --olangc /absolute/olangc --expected-olangc-sha256 SHA256 \
  --expected-ocorec-sha256 SIBLING_SHA256 \
  --llvm-library /absolute/libLLVM.so.22.1-rust-1.97.1-stable
```

`--input-cache DIR` requires every pinned archive and the header package already
in that directory and prevents network acquisition. Every source and tool is
checked before use. Helpers, selector, tools, source inputs, and recipe are
rechecked on completion or failure. Acquisitions and build/preparation commands
respect the disk reserve; interruption retains partial files and exact logs.
The expanded make graph is diagnostic evidence, not a complete unit inventory.

The exporter retains GNU Make recipe-override warning pairs in occurrence order,
binds both origins to exact parsed makefile bytes and source lines, and compares
the diagnostics across its discovery and bound passes. Missing required includes,
unmatched warnings, unsupported origins, and changed inputs still fail. The
original hosted failure and bounded regression results are recorded separately
in `make-diagnostics.validation.json`.

The schema-v2 exporter includes the original dynamic-linker driver and its
GNU-expanded recursive contexts, preserving repeated module obligations and
library variant filters. It checks recursive executable identity, include order,
build profiles, and context stability across both passes.
`make-contexts.validation.json` records 46 controls and a bounded replay of
unchanged original rules with 16 dynamic children. That replay uses authored
support Makefiles; complete configured dependency, action, unit, and assembly
inventories remain unfinished.

`workflow.example.yml` is an inactive hosted ARM64 example outside the workflow
dispatch directory. `hosted-image.lock.json` records the verified official
container manifest/config selection. The reviewed manual workflow
`.github/workflows/gnu-provider-capture.yml` has executed that container on a
native hosted ARM64 builder. Its second run completed the original configure
and Make build; source capture remained incomplete. Both workflow forms retain
raw bootstrap logs and capture evidence on success or failure. This remains
a diagnostic continuation, not a provider qualification gate.

Portable preparation controls:

```sh
python3 -m unittest discover -s tools/ocore-runtime/gnu-providers -p 'test_*.py'
```
