# Tune OSTADIX on this machine

Run from a trusted, up-to-date OSTADIX Git checkout on the target machine.
Use the installed O interpreter and Python 3 backend. Start with the
following command to compare compiler targets, test the optimized
algorithms and build private copies of O, olangc and ocorec.

```bash
OSTADIX_TUNE=all O scripts/ostadix_tune.O backends
```

Repeat on each machine. The script leaves installed programs, shell
configuration and boot settings alone. It runs locally. Copying a native
binary to a different processor can result in unsupported instructions.

## Pick the work to run

| OSTADIX_TUNE | Result |
| --- | --- |
| `audit` | Show CPU model, architecture, topology and allowed IDs without compiling or creating a run directory. |
| `bench` (default) | Compare two C builds and create a local `cc-native` wrapper. |
| `build` | Apply the solver and dominance optimizations in a private source tree, run the Rust checks and benchmarks, then build the three native tools. |
| `all` | Run `bench` followed by `build`. |
| `kernel-prepare` | Generate and validate an x86-64 Linux configuration from matching source and seed. |
| `kernel-build` | Repeat preparation in another directory and build the image and in-tree modules. |

Audit and bench need just [the .O file](../ostadix_tune.O) and an O
installation with its Python backend. Use Python 3.9+ and a POSIX host.
Bench also needs a native GCC or Clang with C11 headers. Set `CC` to one
executable if necessary. The Linux version checks affinity before and after
every trial. A POSIX host without Python CPU affinity support runs unpinned.
A compiler without a supported native target fails explicitly. Physical
validation so far covers Linux x86-64.

For build modes keep the companion files in the checkout. If launching
from elsewhere, set `OSTADIX_TUNE_ROOT` to its absolute path and provide
the matching backend directory. Set `OSTADIX_TUNE_DIR` to put runs on a
different executable filesystem. It defaults to `~/.local/state/ostadix/tune`.

## Use the results

Each run creates a new private directory. Use the directory containing the
printed `report.json`. Substitute its actual path below. Check the status
is `complete` before using any output.

```bash
run=/absolute/path/to/the/completed/run
"$run/bin/O" --eval 'O^(python^(6 * 7)_python)_O' "$run/source/backends"
"$run/bin/olangc" --help
"$run/bin/ocorec" --help
"$run/cc-native" -O2 -c "$run/cpu.c" -o "$run/example.o"
```

The first command should return 42. The C wrapper adds just the tested
native architecture flag to the selected C compiler. Use it for a local
build by setting `CC="$run/cc-native"` for that command. The wrapper exists
after bench or all. The `bin` link exists after build or all. Keep the
run directory together. Successful builds include `source/`, `target/`
and `build.log`. Failed runs retain diagnostic files and can be retried in
a fresh directory. Reports and logs may include private paths.

## What the benchmark measures

The script groups allowed Linux CPU IDs by CPU type from the performance
monitoring devices, falling back to the kernel's CPU capacity or one group.
It samples one CPU per group. Use `OSTADIX_TUNE_CPUS=1,3-5` to select
other allowed CPUs for the C tests. Rust tests inherit the caller's affinity.

The scalar C comparison uses a deterministic 64 KiB input, one warmup pair
and eight measured pairs per core and workload. It alternates order, checks
each program against Python reference values and reports median paired
elapsed-time change. Negative values mean less time. Read the mask and
FNV-1a hash results separately. The report includes flags, target details
where available, digests and individual times. Rerun with similar power,
cooling and background work. The 95 °C check covers samples at benchmark
boundaries on recognized sensors. It does not monitor compilation or control
the hardware.

## What produces the large algorithm gains

Use Git, tar, the project's pinned native Rust toolchain, Cargo dependencies
and a working native linker. Allow several GiB for the private tree and
build outputs. Compilation can take several minutes. The default is two
Cargo jobs. On smaller machines the following lowers build concurrency and
disables release link-time optimization for this invocation.

```bash
OSTADIX_TUNE=build OSTADIX_TUNE_JOBS=1 CARGO_PROFILE_RELEASE_LTO=off \
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 O scripts/ostadix_tune.O backends
```

The build exports committed HEAD. Local edits remain in the input checkout.
Two digest-checked patches adapt the earlier OSTADIX optimizations to the
reviewed source files. A changed source or patch stops the build for review.
The script never applies a patch to your checkout.

* The indexed solver revisits edges affected by changed nodes. Tests compare
  solved graphs, visit counts and budget diagnostics against full scans.
  The measured case is a deliberately reverse-ordered chain of 2,000 edges.
* The verifier caches dominator tree intervals. It checks reachability,
  nonzero entry blocks, siblings and a large SSA graph. The timing compares
  32,768 queries with repeated parent walks and excludes index construction.

Each comparison uses the same native-targeted debug test executable,
optimized method first, three runs. The ratio divides the reference median
by the optimized median. These are workload-specific measurements.
Indexes cost memory and setup time. The experiment does not predict an
end-to-end speedup for every application. Keep the source versions aligned
when using hosted peers because the solver participates in profile identity.

The script requires six exact passing checks including generated source
coverage. It builds release tools with `-C target-cpu=native` and checks
the new O interpreter with the matching backends. It asks olangc to
generate a Cargo project and checks that both optimized source files
match byte for byte. This tests host execution and source inclusion.
It does not qualify foreign machine code or an OS boot.

## Optional x86-64 Linux kernel

Run as an ordinary user with a trusted clean kernel source tree, its exact
distribution configuration and matching Kbuild tools. Check that firmware,
the current kernel and the process expose the intended CPUs and NUMA nodes,
including future hotplug needs. The recipe sizes limits from possible IDs,
independently of benchmark selections. A restricted view can hide hardware.

```bash
export OSTADIX_KERNEL_SRC=/absolute/path/to/trusted/linux
export OSTADIX_KERNEL_SEED="/boot/config-$(uname -r)"
export OSTADIX_BUILD_ROOT=/absolute/path/to/existing/private/build-volume
OSTADIX_TUNE=kernel-prepare O scripts/ostadix_tune.O backends
```

Review the resolved configuration, CPU ceiling, module choices and log
before the separate full build. The original kernel build used about 23 GiB.
See [the kernel recipe](../ostadix_battery.O) for additional tools and limits
and [the guide](../../docs/research/core-ultra-5-226v-guide.pdf) for the
hardware experiment and recovery procedure.

```bash
OSTADIX_TUNE=kernel-build OSTADIX_KERNEL_JOBS=2 O scripts/ostadix_tune.O backends
```

Neither command installs packages, changes the bootloader or reboots.
Keep a known-good generic kernel. Signing, packaging, external modules,
initramfs and boot tests remain separate.

## Developer checks

```bash
O --check scripts/ostadix_tune.O backends
python3 -B -m unittest discover -s tests -p 'test_ostadix_tune*.py' -v
python3 -B scripts/check_language_sources.py validate
```

The contract tests use simulated Cargo results with real Git staging and
patch verification. The separate local smoke requires O and a C compiler.
Use build or all for actual Rust tests and measurements on a new machine.
