# OKernel Linux slot (library instance)

The first slot from [`docs/OKERNEL_SLOTS.md`](../../../docs/OKERNEL_SLOTS.md):
O-core's implementation of the 40 host operations the Linux Kernel Library
(LKL) needs, so a real, unmodified Linux runs as a component.

| File | Role |
|---|---|
| `okslot.c` | The 40 operations, freestanding: green threads, semaphores, mutexes, TLS, timers, allocator, printing |
| `okslot_switch.S` | Context switch, thread entry, `setjmp`/`longjmp` |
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
- `KCFLAGS="-mno-red-zone -mgeneral-regs-only -fno-stack-protector"`; the
  build fails if `lkl.o` touches vector registers or needs any outside
  symbol other than `lkl_printf` and `lkl_bug`, which the slot supplies.

## Execution model

One CPU, cooperative. LKL already serialises Linux behind its own CPU lock,
so a slot thread yields only when it blocks (semaphore, mutex, join) or
exits. When nothing is runnable the scheduler waits on the platform clock
for the earliest armed timer and runs the timer function in a new thread,
matching the POSIX host's `SIGEV_THREAD` behaviour.

## Gate S2-hosted (passed 2026-12-04)

```sh
ocore/slots/lkl/run-hosted-gate.sh /path/to/work
```

Observed on the development PC (i7-6800K, GCC 15.2): Linux 6.18 boots
through `Run /init as init process`; `lkl_start_kernel` returns 0 after 18
threads, about 85 context switches and one timer; forwarded `uname` returns
`Linux 6.18.0+ lkl`, forwarded `getpid` returns 1; halt returns 0. Five
consecutive runs passed. Peak slot heap is about 49 MiB with `mem=48M`.

What this proves: the slot alone supplies every thread, lock, timer and
allocation Linux needs; nothing comes from libc or the host's threads.
What it does not prove: anything about O-core. The next gate (S2-ocore,
boot mode 36) links the same `okslot.o` and `lkl.o` into an O-core image,
with O-core supplying the three platform functions from its serial console,
its clock and a dedicated memory region outside the kernel's size budget.

## Licence

Linux is GPL-2.0; this repository is LGPL-2.1. Per the owner's decision of
2026-12-04, an O-core image that links Linux in is allowed for now and is
distributed under GPL-2.0 terms. No Linux source is stored here: the build
fetches the pinned commit, which is the model omerge will generalise
(kernels installed from package repositories on each machine).
