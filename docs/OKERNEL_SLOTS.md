# OKernel Slots: Foreign Kernels, Virtual Hardware and Personalities

**Status.** The hosted Linux slot booted on x86-64 and on the physical
Orange Pi RV2. On 2026-12-06, an RV64 O-core supervisor booted a Linux
slot on QEMU `virt` and ran Debian's signed static BusyBox in U-mode
through that slot. Its `uname -sr` printed `Linux 6.18.0+` and exited
successfully. Compartment gates C0, C1a and C1 passed on x86-64.
This document adds a *slot mode* to [`ODOMAIN_PLAN.md`](ODOMAIN_PLAN.md)
and records the owner's direction of 2026-12-04.

## 1. Direction

OKernel is an orchestrating kernel that grows by absorbing parts of other
kernels instead of reimplementing them:

- **Slots, not reimplementation.** O-core implements only the interface a
  foreign component expects (a *slot*). The component itself — a whole Linux
  kernel, a Linux driver set, another kernel's subsystem — runs as shipped.
- **Shared privilege is acceptable.** Slotted components may run at O-core's
  privilege, in kernel space. Containment below O-core is not a goal in
  itself. O-core's job is to load, wire, observe, replace and remove them, and
  to bring anything it chooses into its own space.
- **Virtual, not emulated.** Hardware is virtualized the way memory is: a
  kernel sees a *virtual* device that O-core maps onto real hardware (or onto
  a slice of it, or onto another kernel's driver), just as a virtual address
  maps onto a real frame. Nothing executes through an instruction-set
  emulator. Instruction emulation (QEMU TCG) is retired from the system.
- **Personalities.** Each process or instance speaks the ABI it was built for
  (native O, Linux, Plan 9/9P, …); O-core switches personality per caller.
- **omerge** builds anything from source with fully written-out per-machine
  CPU flags, and also ingests binary packages such as Debian `.deb`s.

Terms used below:

| Term | Meaning |
|---|---|
| slot | The O-core-implemented interface a foreign component binds to |
| instance | One loaded copy of a slotted component, e.g. one Linux kernel |
| generation | A monotonically numbered identity for an instance; stale generations are refused |
| virtual device | A device O-core presents to an instance; backed by real hardware, a slice of it, or another instance's driver |
| backend | The instance (or O-core) that owns the real hardware behind a virtual device |

## 2. The Linux slot

Linux drivers are written against Linux's internal kernel interfaces, which
change every release; they are not an ABI. A slot therefore hosts **Linux
itself** rather than imitating its internals:

- **Mechanism.** An `okernel` architecture port of Linux, in the style of the
  Linux Kernel Library (LKL): unmodified Linux core, drivers and subsystems,
  built against a small arch layer whose only job is to obtain memory,
  threads, interrupts, timers and DMA mappings from O-core. That arch layer is
  the slot. Everything above it is genuine Linux.
- **The slot interface, measured.** LKL upstream (github.com/lkl/linux,
  checked 2026-12-04 at 6dd755005, Linux 6.18) keeps its whole port in
  `arch/lkl` (about 5,200 lines) and asks its host for 40 operations:
  print/panic; semaphores and mutexes; threads and thread-local storage;
  memory and page allocation; time and one-shot timers; `ioremap`/I/O-memory
  access; a jump buffer; `mmap`/`munmap` and shared memory. An O-core
  implementation of those 40 operations is the first concrete Linux slot.
- **Binary modules need a second instance kind.** LKL is its own
  architecture (`ARCH=lkl`) and has no loadable-module support, so Debian's
  x86-64 `.ko` files can never load into it; their layouts and calls are tied
  to Debian's x86-64 build. Two instance kinds therefore exist:
  - *library instance* (LKL): Linux compiled for the slot; drivers are reused
    at source level (omerge builds them from Debian's or upstream source for
    `ARCH=lkl`). Cheapest to host; no binary `.ko` reuse.
  - *native instance*: Debian's own x86-64 kernel image and its unmodified
    `.ko` set, running with its own hardware-translated physical address view
    (VT-x/EPT) and O-core owning the machine underneath. This is the only way
    to reuse Debian's binary modules byte for byte. It uses the CPU's address
    translation, not instruction emulation.
- **Syscalls without reimplementation.** The Linux personality forwards Linux
  system calls from Linux-personality processes to a slotted Linux instance,
  which already implements them. O-core keeps only identity, scheduling and
  the per-process descriptor table (`linux_fd_table.oc`) on its side.
- **Several instances, several versions.** Instances are independent: one
  Linux for storage, one for networking, one per GPU, or different Linux
  versions side by side when a driver needs an older or newer kernel.

## 3. Lifecycle, crashes and replacement

The generation-bound replacement already proven at small scale for
personality services (Modes 25/26: withdraw generation, revoke, health-gate a
replacement, publish, refuse stale calls) is the model for whole instances.

- **Catching failure.** O-core owns the exception and interrupt tables, so a
  fault in an instance reaches O-core's handler first. Linux `panic()`/`BUG()`
  route through the arch port, which is O-core code. A watchdog (NMI-based on
  x86-64) catches hangs.
- **On failure.** Freeze the instance, revoke its memory, interrupts and
  device bindings, reset its devices, and start a replacement. A **warm
  spare** (an instance already loaded and idle) makes the swap take
  milliseconds rather than a boot.
- **Containment: compiler-enforced compartments first.** Separate page
  tables or protection keys alone do not contain code at full privilege:
  such code can load its own page tables or rewrite its own key register,
  so they stop only accidental stray writes. The owner's decision of
  2026-12-04 is that instances omerge builds from source (the Linux library
  instance first) are contained by a **compiler-enforced compartment**
  (section 5a) instead of a virtualization boundary: every memory access,
  return and indirect branch is masked into the instance's own 4 GiB region,
  and an independent verifier checks the final machine code before load.
  Crossing between an instance and O-core then costs about a function call,
  where a VM exit costs about 0.7 us on the development PC. Code that only
  exists as binaries (for example NVIDIA's closed driver for Pascal GPUs)
  cannot be recompiled and is outside this mechanism. The IOMMU confines each
  instance's DMA to its own devices; no CPU-side mechanism, compartment or
  virtualization, can do that.
- **What a restart loses.** State held only inside the crashed instance
  (connections, caches, driver state). Drivers re-probe. Processes are told
  through their personality (e.g. a reset connection) rather than killed.

## 4. Virtual hardware

- **Front and back.** An instance that owns a real device runs its real
  driver (the backend). Every other consumer sees a virtual device presented
  by O-core using a standard paravirtual interface Linux already drives
  (virtio net/blk/gpu/input/sound, vsock). Because front and back share one
  address space, O-core can pass buffers by reference instead of copying.
- **What this buys.** A backend instance can crash and be replaced while
  consumers' virtual devices stay up (traffic pauses, then continues). One
  physical device can serve many instances. Capacity can be overcommitted the
  way memory is. An instance can be paused, snapshotted or moved, because
  O-core holds its virtual devices' state.
- **Limits.** Throughput cannot be overcommitted: simultaneous peak demand is
  shared. Memory overcommit needs backing (compression, swap, identical-page
  merging). Each virtual hop costs a little latency.
- **CPU and memory.** Instances get virtual CPUs (O-core time-slices them onto
  real cores) and memory O-core may overcommit. On x86-64 the processor's
  virtualization extensions (VT-x with EPT) are used to give an instance its
  own physical-address view at native speed where that is cheaper than
  paravirtual paging. This is hardware-assisted address translation, not
  instruction emulation.

## 5a. Compiler-enforced compartments

An instance's code is compiled to assembly, rewritten by
`ocore/compartment/sfi_rewrite.py`, linked into a flat image, and admitted
only if `ocore/compartment/sfi_verify.py` accepts the final machine code
(scheme `sfi-x86_64-v1`). r15 holds the region base and is never written;
r14 is written only through 32-bit operations, so `[r15+r14]` always lands
in the region; rsp is re-masked after every explicit write; returns and
indirect calls go through `and r14d,-32 ; lea r11,[r15+r14] ; jmp/call r11`
inside one 32-byte bundle; privileged and system-call instructions are
refused. The rewriter and the compiler are not trusted; the verifier and
its decoder are. Gate C0 (`ocore/compartment/run-gate.sh`) is a deletion
test: the same C code breaches the host five ways without the compartment
and is contained in all five with it. Gates C1a
(`ocore/compartment/lkl/build-verify.sh`) and C1
(`ocore/compartment/lkl/run-gate.sh`) passed on 2026-12-04: the pinned LKL is
built through the compartment and passes the S2-hosted gate inside it, with host
operations entered through verified gates. Both run in a hosted process.

## 5. Heterogeneous GPUs in one machine

A single Linux kernel can load only one version of NVIDIA's driver, and each
driver branch drops older GPU generations, so dissimilar NVIDIA cards often
cannot all be driven from one kernel. With slots:

- each GPU is bound to its **own Linux instance**, built from a Linux version
  that the matching driver branch supports, with that branch's module loaded;
- the IOMMU confines each GPU's DMA to its instance; each GPU must sit in its
  own IOMMU group (on this development PC the GTX 1070 is alone in group 44
  with its HDMI audio function, and the IOMMU is active);
- O-core presents each GPU's work to consumers as a virtual GPU (or hands a
  consumer the whole device), and display output follows whichever instance
  owns the connector.

This gives several incompatible GPUs useful work in one machine. It does not
make them cooperate as one GPU (no SLI/NVLink pooling); work is placed per
GPU. Gate: two GPUs needing different NVIDIA driver branches each run a
compute job concurrently in separate instances on one machine.

## 6. omerge and binary packages

On x86-64, the omerge source-build command uses a verified Gentoo amd64 stage3 and
Portage with the Ostadix overlay. Gates O0–O4 cover setup, the explicit
machine profile, C and Rust package builds, and compiling O-core through
`ocore.eclass`. OC1 builds the compartmented Linux slot in that root.

On the Orange Pi RV2, `omerge setup` verified the RV64 LP64D OpenRC
stage3 `20261130T170103Z` and generated the board profile
`c1b13dbcf217ef16`. Portage built GNU Hello in that root with the board
flags in all 83 C compilation commands. The installed executable printed
`Hello, world!` on the board. A separate host Cargo build ran a scalar
program with the [RV64 configuration fragment](../tools/omerge/orangepi-rv2.make.conf).
The Rust and O-core overlay gates in the RV64 stage3 remain open.

`tools/omerge/omerge.py import-deb` and `o tool omerge import-deb` resolve
Debian 13 packages for an explicit architecture. The importer stages the
payload and dependency closure under merged `/usr`, skips maintainer scripts
and records each archive's identity, signed index and release in the receipt.
The [omerge README](../tools/omerge/README.md#import-a-signed-debian-package)
includes the tested keyring recipe and a complete `riscv64` invocation.

On the Orange Pi RV2, the staged Debian `busybox-static` version
`1:1.37.0-6+b9` returned `riscv64` for `uname -m` under the board's
Linux. The physical board also ran the hosted Linux slot and its RV64
context-switch and nonlocal-jump test.

For the S8 execution gate, OpenSBI booted an O-core supervisor on a
single-hart QEMU `virt` machine. O-core loaded the signed RV64 ELF in a
user address space. BusyBox called `uname`, wrote `Linux 6.18.0+\n`
through the slot's Linux pipe and issued `exit_group(0)`. The gate records
the source archive, embedded ELF and serial transcript. Physical RV2
supervisor boot remains open. Kernel modules require a matching Linux
instance. [Reproduce the signed execution gate.](../ocore/slots/lkl/README.md#rv64-signed-debian-execution)

## 7. Retiring QEMU

QEMU appears in about 250 files: the live ISO's unified console (an AArch64
monitor under QEMU TCG on the X12), the Plan 9 gates, smoke scripts and their
evidence. Deleting it in one pass would break every working boot and test.
Each QEMU-based function is retired only when its native replacement passes
the same acceptance gate:

1. **Native x86-64 O-core on the X12.** The monitor stops being an AArch64
   guest under TCG and boots natively from the ISO (the x86-64 UEFI build and
   Modes 25/26 exist today as the starting point).
2. **Linux slot instance** replaces the Linux guest under QEMU; the unified
   console talks to it through the Linux personality and virtual devices.
3. **Plan 9** moves to the 9P personality plus a slotted or native 9front
   component; the QEMU Plan 9 gates are kept until the replacement passes them.
4. **Remove QEMU from the runtime**, the frozen runtime and the ISO.
5. **Testing.** Booting a kernel needs a machine. Until physical-hardware runs
   are automated, QEMU/KVM may remain as an external *test bench* that boots
   the native O-core image the way a lab instrument would; it is never part of
   the shipped system. Removing it from testing as well is a separate owner
   decision.

## 8. Milestones and acceptance gates

| # | Milestone | Gate |
|---|---|---|
| S0 | This design accepted into the plan | Owner review |
| S1 | Native x86-64 O-core boots from the X12 ISO with serial console | Physical X12 boot log, no QEMU in the image |
| S2 | O-core implements LKL's host operations | S2-hosted passed on x86-64 (2026-12-04) and the physical Orange Pi RV2 (2026-12-06). Linux booted to init with 36 of 40 operations, answered `uname` and `getpid`, completed a two-second `nanosleep` with flat slot heap use and halted. The RV64 slot also booted under an O-core supervisor on QEMU `virt`. x86-64 boot mode 36 remains open. |
| S3 | One Linux instance runs inside O-core | Passed for one RV64 Linux instance on QEMU `virt` (2026-12-06). The instance served a U-mode process's `uname` and output through a Linux pipe. |
| S4 | Crash and replace | Injected panic: generation N revoked, N+1 serves the same process; warm-spare swap time recorded |
| S5 | Virtual devices | virtio-net/blk front ends in one instance backed by another instance's real driver; backend restart without consumer failure |
| S6 | Debian modules | A native instance runs Debian's own 6.12.118 kernel image and loads its unmodified `.ko` set for X12 hardware |
| S7 | Heterogeneous GPUs | Two GPUs needing different NVIDIA branches run concurrently in separate instances |
| S8 | omerge `.deb` import | Passed for Debian's signed RV64 `busybox-static` (2026-12-06). Its staged executable ran `uname -sr` under OKernel's Linux personality on QEMU `virt` and exited with status zero. |
| C0 | Compiler-enforced compartment | **Passed 2026-12-04** (`ocore/compartment/run-gate.sh`: control breaches 5 of 5, compartment contains 5 of 5 with identical results, verifier rejects the control and 6 of 6 tampered images) |
| C1a | Linux compiles as a compartment | **Passed 2026-12-04** (`ocore/compartment/lkl/build-verify.sh`: the pinned LKL, every file through the rewriter, links into one image whose 584,669 instructions all pass the verifier) |
| C1 | Linux library instance in a compartment | **Passed 2026-12-04** (`ocore/compartment/lkl/run-gate.sh`: Linux, the slot and the harness in one verified image; every S2-hosted marker passes confined; four host gates; the console gate refuses host buffers; verifier hardened after the 2026-12-06 independent review, `ocore/compartment/REVIEW-20261206.md`) |
| S9 | QEMU removed from the shipped system | ISO and frozen runtime contain no QEMU; all previous ISO gates pass natively |

## 9. Owner decisions

- **Licensing (decided 2026-12-04).** The repository stays LGPL-2.1. Images
  that link Linux into O-core are allowed for now; such a combined image is
  distributed under GPL-2.0 terms (LGPL-2.1 section 3 permits this), while
  the repository's own files keep their licence. This is interim.
- **Direction.** Foreign kernels are not to be carried in this repository.
  omerge will install them from package repositories (source or binary),
  unpack and configure them per machine, autonomously, so licence terms
  attach to the fetched package rather than to O-core. Linux is the first
  case; other kernels follow the same path.

## 10. Non-claims

The RV64 supervisor gate covers one signed, static user program and its
startup and output syscalls under system emulation. General Linux ABI
coverage, running the supervisor on physical hardware, device-driver
compatibility and GPU pooling remain open. C0, C1a and C1 cover compiled
x86-64 code in a hosted process, checked by the verifier's own decoder.
Kernel-privilege compartment operation and containment of binary-only code
require separate qualification.
