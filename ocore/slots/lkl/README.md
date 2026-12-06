# OKernel Linux slot (library instance)

The first slot from [`docs/OKERNEL_SLOTS.md`](../../../docs/OKERNEL_SLOTS.md):
O-core's implementation of the Linux Kernel Library (LKL) host operations
(36 of LKL's 40 are installed; see below), so a real, unmodified Linux runs as a component.

| File | Role |
|---|---|
| `okslot.c` | The host operations, freestanding: green threads, semaphores, mutexes, TLS, timers, allocator, printing |
| `okslot_switch.S`, `okslot_switch_riscv64.S` | x86-64 and RV64 context switches, thread entry, `setjmp`/`longjmp` |
| `riscv64/supervisor_platform.c` | OpenSBI console and shutdown, device-tree timebase and boot seed, slot heap and boot-stack bounds |
| `riscv64/user_image.c`, `riscv64/user_image.S`, `riscv64/personality.c` | Sv39 user image and startup stack, U-mode entry and traps, Linux syscall dispatch |
| `okslot.h` | The platform contract: console write, monotonic clock, one memory region |
| `harness_hosted.c` | Self-containment harness: a static image with no libc that uses only `write`, `clock_gettime` and `exit_group` |
| `build-lkl.sh` | Fetches the pinned LKL commit (never vendored) and builds `lkl.o` with kernel-safe code generation |
| `lkl.config` | Pinned LKL configuration (tinyconfig + 64BIT, PRINTK, PROC_FS, SYSFS, TMPFS, DEVTMPFS, host memcpy) |
| `run-hosted-gate.sh` | Gate S2-hosted |

## Pins

- LKL `https://github.com/lkl/linux.git` at
  `6dd755005eda18a701356850d3085f14ed79b211` (Linux 6.18).
- `lkl.config` SHA-256
  `61b4be414da7b73959eb00627abc74efca0be5bc9d28a0b82eb133f6334e8d5b`.
- The x86-64 build uses `-mno-red-zone -mgeneral-regs-only -fno-stack-protector`.
  The RV64 build selects `elf64-littleriscv` and compiles LKL and the slot
  with `-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany -mno-relax`.
  The integer ABI keeps floating-point and vector registers out of the slot
  context. Both builds check the unresolved symbols in `lkl.o`.

## Which operations

36 of the 40 table entries are installed. `mmap`, `munmap`, `shmem_init`
and `shmem_mmap` stay null because LKL uses them only in `CONFIG_MMU`
builds and the pinned configuration is no-MMU. `ioremap` and
`iomem_access` are installed but refuse every request until device slots
exist. The gate asserts the count.

## Execution model

One CPU, cooperative. LKL already serialises Linux behind its own CPU lock,
so a slot thread yields only when it blocks (semaphore, mutex, join) or
exits. When nothing is runnable the scheduler waits on the platform clock
for the earliest armed timer and runs the timer function in a new thread,
matching the POSIX host's detached `SIGEV_THREAD` threads. Slot threads
have 256 KiB stacks with a canary checked at every switch.

## Gate S2-hosted

```sh
ocore/slots/lkl/run-hosted-gate.sh /path/to/work
```

On 2026-12-04 the development PC (i7-6800K, GCC 15.2) booted Linux 6.18
through `Run /init as init process`; `lkl_start_kernel` returns 0 after 18
threads, about 85 context switches and one timer; forwarded `uname` returns
`Linux 6.18.0+ lkl`, forwarded `getpid` returns 1; a forwarded 2-second
`nanosleep` returns 0 with slot heap use unchanged across it (the timer-leak
check: with timer threads left undetached the same run exhausts memory and
halts); halt returns 0. Peak slot heap is about 52 MiB with `mem=48M`.

On 2026-12-06 the hosted RV64 executable ran on the physical Orange Pi RV2.
The Linux slot started 19 threads and returned `Linux 6.18.0+ lkl` for
the forwarded `uname` and 1 for `getpid`. Its two-second `nanosleep`
returned zero with 54,808,320 bytes of slot heap in use before and after.
The slot halted successfully. The harness used the board's Linux for
console output, time and process exit. x86-64 O-core boot mode 36 remains
open.

## RV64 context and firmware checks

On the Orange Pi RV2, the RV64 context test switched between two stacks and
checked all twelve callee-saved integer registers, the restored stack pointer,
the thread entry argument and both zero and nonzero `longjmp` values.

```sh
python3 -m unittest discover -s tests -p test_okslot_riscv64_context.py -v
```

A separate RV64 supervisor probe booted under OpenSBI on QEMU `virt`. The
platform read the 10 MHz timer frequency from `/cpus/timebase-frequency`,
read the hardware time CSR and obtained 16 bytes from `/chosen/rng-seed`.
The boot interface makes those bytes available once for the Linux process
startup stack. A missing seed or timebase causes platform initialization to
fail. The slot allocates a 96 MiB arena and boots LKL with `mem=48M`.

## RV64 signed Debian execution

On 2026-12-06 OpenSBI booted an O-core supervisor with one Linux slot on
QEMU `virt` (TCG, one hart, 256 MiB). O-core loaded the RV64 static ELF
from Debian's `busybox-static` version `1:1.37.0-6+b9` into an Sv39
user address space and entered it with `busybox uname -sr`. BusyBox's
U-mode ecalls reached O-core. The Linux slot supplied the `uname` result
and carried the program's stdout through a pipe. BusyBox printed
`Linux 6.18.0+` and called `exit_group(0)`.

To repeat on an RV64 Linux host, first follow the
[signed BusyBox import](../../../tools/omerge/README.md#import-a-signed-debian-package).
Keep its `$work` directory with the APT indexes, keyring and archive.
The following commands also require native GCC and binutils, the kernel
build tools, Cargo, `qemu-system-riscv64` and a generic RV64 OpenSBI
`fw_dynamic.bin`. Set `OPENSBI_BIN` to the absolute path of that firmware.

```sh
cargo build --locked --bin ocorec
ocore/slots/lkl/run-hosted-gate.sh "$work/slot"
python3 scripts/check_omerge_rv64_personality.py \
    --import-dir "$work/import" --lkl-object "$work/slot/lkl/lkl.o" \
    --opensbi "$OPENSBI_BIN" --output-dir "$work/personality"
```

The runner rechecks the Debian signatures and package index, compares the
staged ELF with the archive and verifies the linked supervisor contains
those same bytes. A successful run writes `"ok": true` to
`$work/personality/receipt.json` and records the guest console in
`$work/personality/qemu.stdout`. Choose a fresh `--output-dir` for each
run. The current workload covers one static process under RV64 system
emulation. Physical RV2 supervisor boot and broader Linux process support
remain open.

## Licence

Linux is GPL-2.0; this repository is LGPL-2.1. Per the owner's decision of
2026-12-04, an O-core image that links Linux in is allowed for now and is
distributed under GPL-2.0 terms. No Linux source is stored here: the build
fetches the pinned commit, which is the model omerge will generalise
(kernels installed from package repositories on each machine).
