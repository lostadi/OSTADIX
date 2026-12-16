# Reproduce the Core Ultra 5 226V tests

See the [guide](../../docs/research/core-ultra-5-226v-guide.pdf) and its
[LaTeX source](../../docs/research/core-ultra-5-226v-guide.tex) for the
optimization history and interpretation. The December records are in
[`results/`](results/). Each suite can run independently after setup.

## Set up a private run

Use Bash from this directory on x86-64 Linux with Python 3.11 or later.
The Python scripts use the standard library. Pick a writable temporary
filesystem that allows execution. Run as a regular user.

```bash
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel)
out=$(mktemp -d "${TMPDIR:-/tmp}/226v.XXXXXXXX")
out=$(realpath "$out")
printf 'Output directory %s\n' "$out"
python3 -B -m unittest -v
taskset -pc "$$"
cat /sys/bus/event_source/devices/{cpu_core,cpu_atom}/cpus
```

The unit tests exercise CPU checks, kernel image rejection, guest messages
and paired statistics. They also recompute the published tables from
the checked-in records without starting a guest. The recorded host used
Python 3.14.4, GCC 15.2.0 and QEMU 10.2.1. CPUs 0–3 were performance
cores and 4–7 efficiency cores.
Check the mapping and allowed CPU list on your own machine.

The recorded runs used AC power and a `performance` energy preference.
Keep power, cooling and background load comparable. Run one suite at a time.
Let temperatures settle between runs. Each JSON
destination must be new. Keep any interrupted run and use a fresh path
on retry. Thermal samples can miss brief peaks.

## Compare compiler targets on the host

This suite needs GCC, libc development files and GNU `objdump` from
binutils. A fresh checkout contains the source and input generator.

```bash
python3 -B cpu.py --cpus 0,4 --smoke --output "$out/cpu-smoke.json"
python3 -B cpu.py --cpus 0,4 --output "$out/cpu.json"
```

Both builds use `-O2`. The generic build uses `-march=x86-64 -mtune=generic`
and the host build uses `-march=native`. Each CPU runs a bit-mask workload
and an FNV-1a hash on the same 64 KiB input. Python independently computes
the expected values. Each workload has two warmup pairs and twelve measured
pairs in alternating order. Check `status` for `ok`, `smoke` for `false`
and `trials` for 112 rows with the two CPU IDs above. The JSON includes
compiler commands, resolved targets, instruction mnemonics and nanoseconds.
The CPU test checks available temperature samples before and after each
trial. The KVM loop samples package temperature. Both abort at 95 °C.

## Record a host baseline and compare after a reflash

Use a trusted source tree and an executable filesystem. A physical host
run needs no QEMU or KVM. The recorded host build used GCC 15.2.0
(Ubuntu 15.2.0-16ubuntu1) and static libc. The runner needs Python 3.11+,
Linux procfs, util-linux taskset, CPU temperature readings and access to
CPUs 0 and 4. Use the same laptop on both installations and check its PMU
maps. The retained December host run is in [host.json](results/host.json).

```bash
gcc -static -O2 -Wall -Wextra -Werror -std=c11 -march=x86-64 \
  -mtune=generic -DHOST_PROBE -o "$out/host-probe" guest.c
cp host.py kernel.py context226.py compare.py "$out/"
(
  cd "$out"
  sha256sum host-probe > host-probe.sha256
  digest=$(cut -d' ' -f1 host-probe.sha256)
  python3 -B host.py --binary ./host-probe --sha256 "$digest" --output before.json
)
```

Copy the whole output directory to separate storage and keep the original
digest. In that saved directory on the next OS, use the very same binary.
The script checks the digest, CPU affinity, thread ID, pipe and memory
values. It runs three launches per core with five measured batches after
one warmup in each launch. It stops at a sampled 95 °C.

```bash
sha256sum -c host-probe.sha256
digest=$(cut -d' ' -f1 host-probe.sha256)
python3 -B host.py --binary ./host-probe --sha256 "$digest" --output after.json
python3 -B compare.py before.json after.json
```

The comparison checks both summaries against the raw batches and requires
matching binaries, CPU model and PMU maps. It warns about power and
throttle differences. Read the change as 100 times the ratio of after
to before times minus 100. Negative values mean less elapsed time.
The summary alone cannot separate an OS change from changes to drivers,
power, cooling or load. Keep this comparison separate from KVM results.

## Boot the two kernels under KVM

Use a compatible host with access to `/dev/kvm`, host CPUs 4 and 5,
`x86_pkg_temp` in sysfs, `taskset`, `qemu-system-x86_64`, GCC and static
libc. Supply a readable copy of the custom boot image. If you already
have the matching generic image, point `generic` at it and skip the download.

```bash
bash fetch-ubuntu-generic.sh "$out/reference"
generic="$out/reference/vmlinuz-7.0.0-38-generic"
custom=/boot/vmlinuz-7.0.14-38-ostadix-native
python3 -B kernel.py --generic "$generic" --custom "$custom" \
  --smoke --output "$out/kernel-smoke.json"
python3 -B kernel.py --generic "$generic" --custom "$custom" \
  --output "$out/kernel.json"
```

The optional download uses Bash, coreutils, awk, grep, curl, gpgv,
ubuntu-keyring, xz-utils, dpkg and tar. It checks signed Ubuntu snapshot
metadata and package hashes, then extracts one file without installing it.
`kernel.py` checks both image hashes before starting QEMU.

Each guest gets two virtual CPUs, 512 MiB RAM and the same static test
program as PID 1. QEMU has no guest disks or network. The harness checks
the release and all six batches of syscall, affinity, pipe and mapping
operations. It discards the first batch for timing. Look for eight
alternating boot pairs and `status` set to `complete`. Each boot retains
`batches_ns` and `ns_per_op`. These timings cover work inside KVM.

The saved `kernel-a.json` used the earlier runner below. This optional
command requires the named revision in your Git history. The runner for
`kernel-b.json` added host telemetry, status and partial results on
failure. Both used identical guest binaries and ramdisks. Run B used
revision `75d0af54b787136a995dd8d136e4182eb7de85e7`. Both revisions include the
original guest source. The later host build option changed its source
digest. A smoke run confirmed that the default guest binary and ramdisk
still matched both series byte for byte under the same toolchain. Run A lacks
a status field. Check its eight complete pairs and summary.

```bash
rev=877f7357a5e942d4117c76b95fbcd9e70a070a5d
mkdir "$out/run-a"
git -C "$root" archive "$rev" benchmarks/core_ultra_226v |
  tar -x -C "$out/run-a"
python3 -B "$out/run-a/benchmarks/core_ultra_226v/kernel.py" \
  --generic "$generic" --custom "$custom" --output "$out/kernel-a.json"
```

## Check the archived runtime and supervisor

These tests need trusted November executables from the private native
bundle. Set `archive` to its extracted root containing `target/`. The
commands below default to the original build checkout. They require
GNU coreutils and a compatible Linux host. The supervisor exercises
signals and cleanup on its own child processes.

```bash
archive="$root"
b="$archive/target/debug/deps/ostadix_api-2fbed48cb2e30732"
t="$archive/target/native-host/continuation-20261102"
printf '%s  %s\n' \
  8351414af109d706cde510c998f231a8eb72131879a5cf83344e10605196b060 "$b" \
  5a46daca055bcdec1d70329d5ee988cf40b04d54ded214b61dc552c2a03b097d "$t/native-build-tests" |
  sha256sum -c -
mkdir "$out/runtime"
(
  cd "$out/runtime"
  HOME=$PWD TMPDIR=$PWD timeout 100s "$b" --test-threads=1 \
    cpu_policy:: scheduler:: executor:: eval::tests::group_ zero_budget \
    collecting_groups_propagate_owner_control \
    autonomous_single_request_checks_owner_control \
    first_wins_launches_later_contenders_before_earlier_ones_finish \
    2>&1 | tee "$out/runtime-tests.log"
  HOME=$PWD TMPDIR=$PWD timeout 100s "$t/native-build-tests" --test-threads=1 \
    2>&1 | tee "$out/supervisor-tests.log"
)
```

Expect 80 runtime passes with one ignored scheduler benchmark and 14
supervisor passes with six ignored freezer tests. The latter need a
systemd user manager with delegated cgroup v2 freezer access. Run them
separately and record any unavailable delegation as untested.

```bash
(
  cd "$out/runtime"
  systemd-run --user --quiet --pipe --wait --collect --property=Delegate=yes \
    --property=RuntimeMaxSec=60s --working-directory="$PWD" \
    "$t/native-build-tests" --ignored --test-threads=1 supervisor::tests::freezer_ \
    2>&1 | tee "$out/freezer-tests.log"
)
```

Check for six passes. Compare all three logs with their namesakes in `results/`.

## Replay the archived workloads

Use the same `b` as above. Set `base` to the original native-host directory
with its separately retained Ubuntu package payloads. The November ZIP
alone lacks these payloads. Keep the original layout under `base`.

- `measurements/postboot-20261022/` supplies `source-corpus.bin` and `workload.py`.
- `packages/cohort/root/usr/bin/gzip` supplies the native compressor.
- `toolchain-packages/payload/python3.14/usr/` and `apt/tools/usr/` supply
  the interpreter and library paths.

The runner requires CPU 4, readable `coretemp` sensors, `/usr/bin/taskset`
and matching stock `/usr/bin/gzip` and `/usr/bin/python3.14`. It checks
seven SHA-256 values before launching any workload.

```bash
base="$root/target/native-host"
python3 -B replay.py --base "$base" --tests "$b" --output "$out/replay.json"
```

Check `status` for `complete`, `checks_passed` for 4 and `trials` for 73
valid rows. The graph, dominance and scheduler benchmarks run three times
each in the debug executable. Gzip, Python arithmetic and Python JSON each
use two warmup pairs and eight measured pairs in alternating order.
The script checks each output, times gzip externally and uses the Python
worker's internal clock. It waits up to 30 seconds for a starting sample
at or below 89 °C and rejects a trial at 95 °C or a throttle counter change.

Keep the full JSON and logs alongside the checkout revision. Compare
`before` and `after` for changes in power, load and throttle counters.
Use measured pairs for analysis and retain warmups for inspection.
