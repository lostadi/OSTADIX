# Compiler-enforced compartments (`sfi-x86_64-v1`)

A compartment confines compiled code to its own 4 GiB region of a shared
address space without a virtualization boundary. It is the containment
mechanism for instances that omerge builds from source, starting with the
Linux library instance (see `docs/OKERNEL_SLOTS.md`, section 5a). Crossing
into or out of a compartment costs about a function call.

## How it works

| Piece | Role | Trusted? |
|---|---|---|
| `sfi_rewrite.py` | Rewrites Intel-syntax assembly from any compiler (GCC, ocorec) | no |
| `sfi_verify.py` | Checks the final linked machine code | **yes** |
| `compart.ld`, `gate.S` | Flat image layout; the first four bundles are host gates (exit, console write, clock, halt) | layout only |
| `build.sh` | compile, rewrite, assemble, link, verify | no |
| `sfi-cc` | compiler wrapper for whole projects (kbuild: `make CC=sfi-cc`) | no |
| `test/host.c` | Reference loader: reserves the region, writes the exit gate, enters, contains faults | yes |

The rules:
- **Region base.** r15 holds the region base and is never written by
  compartment code.
- **Data accesses.** r14 is written only through 32-bit operations, so its
  upper half is always zero. Every data access is therefore one of:
  - `[r15+r14]`;
  - rsp-relative with a small displacement;
  - rip-relative inside the image.
- **Stack pointer.** rsp is re-masked into the region in the same bundle as
  every explicit write to it. `leave` is expanded so the mask happens first.
- **Branches.** Returns and indirect calls and jumps all use
  `and r14d,-32 ; lea r11,[r15+r14] ; call/jmp r11` within one 32-byte
  bundle, so they can only reach bundle starts in the region.
- **Layout.** Function entries are bundle-aligned and every call ends
  exactly at a bundle end. No instruction or alignment padding straddles a
  bundle boundary.
- **Allowed instructions only.** The verifier accepts only an allow-list of
  integer instructions. Everything else is refused: privileged instructions,
  system calls, segment, control, debug, vector and x87 registers, fs/gs
  overrides, and instructions such as `movdir64b` that address memory through
  a register outside the brackets. String instructions are allowed only with
  rsi and rdi masked in the same bundle.
- **No entry into a group.** A direct branch may not land inside a masked
  group (string, rsp or indirect-branch masks), only on its first
  instruction. The host gate bundles hold int3 when verified and may be
  entered only at a bundle start, because the loader writes their code
  afterwards.
- **Every byte decoded.** Code is filled with int3 to the end of its page,
  the decoded code must end exactly at `__compart_text_end`, and runs of
  zero bytes are decoded rather than skipped.
- **Own decoder.** `x86dec.py` decodes the bytes and accepts only the
  allowed integer instructions, with structured operands. Segment and
  address-size prefixes, vector and x87 code, and encodings that Intel and
  AMD execute differently (such as a 16-bit prefix on a jump) are refused.
- **Recognised operands only.** Every operand must be a general register,
  an immediate, or an allowed memory form. rsp may be written only by
  `mov`/`lea`/`add`/`sub`/`and` (then re-masked) and read only by
  `mov`/`cmp`/`test`/`cmovcc`.

C sources are compiled with `-ffixed-r14 -ffixed-r15 -fno-jump-tables
-mno-red-zone -mgeneral-regs-only -fcf-protection=none -fpie
-fvisibility=hidden` (see `build.sh`).

## Gate C0 — passed 2026-12-04 on the development PC (i7-6800K)

`ocore/compartment/run-gate.sh WORK_DIR` is a deletion test:
- **Control.** The same C code built without the compartment breaches the
  host in all five ways tried:
  - reading a host secret;
  - writing host memory;
  - bulk-writing host memory;
  - overwriting its own return address to run host code;
  - calling host code through a pointer.

  The verifier rejects that image.
- **Confined.** Built with the compartment, the image verifies and computes
  the identical result. Every attack ends in a fault inside the compartment's
  own region, at the region base plus the host address it aimed for. Host
  memory stays intact and no host code runs.
- **Escapes found in review.** `test/run-escapes.sh` builds every program in
  `test/escapes/` and requires the verifier to reject it, and a control
  program to pass. Each program is an escape found by the two
  2026-12-06 independent reviews (see `REVIEW-20261206.md`). Five of them
  escaped the host before the fix.
- **Tampering.** The verifier rejects six tampered copies of the verified
  image. This only shows that the patterns it was written to catch are
  caught; it is not a proof of soundness. The six copies contain:
  - an unmasked load;
  - an unaligned indirect branch;
  - an unmasked indirect branch;
  - a 64-bit write to r14;
  - a system call;
  - a write to r15.
- **Cost.** A table-walking loop ran in 0.042 s unconfined and 0.046 s
  confined.

## Gate C1a — passed 2026-12-04

`ocore/compartment/lkl/build-verify.sh WORK_DIR` fetches the pinned Linux
library kernel. It uses the same LKL commit and config as `ocore/slots/lkl`.
It builds the kernel with `make ARCH=lkl CC=ocore/compartment/sfi-cc`, which
sends every compiled file of Linux 6.18 through the rewriter. It then links
the result into a compartment image.

The **whole image passes the verifier: 584,669 instructions with no
violations**. The result reproduces from a fresh fetch, and lkl.o's
external references are the same three as the ordinary build.

Two whole-kernel details are handled:
- **Old byte registers.** x86 cannot encode `ah`/`bh`/`ch`/`dh` together
  with the prefix that `[r15+r14]` needs. The rewriter swaps the byte into
  its low partner with `xchg`, which leaves the flags alone.
- **Linker padding.** LKL's generated linker script pads code groups with
  multi-byte nops, which the build changes to int3 fill. Every rewritten
  code section also ends on a bundle boundary, so no linker padding can
  straddle one.

## Gate C1 — passed 2026-12-04 on the development PC (i7-6800K)

`ocore/compartment/lkl/run-gate.sh WORK_DIR` runs C1a, then builds one
compartment image holding Linux, the OKernel Linux slot (`okslot.c`,
unchanged), the S2-hosted harness and the slot's context switch. The whole
image verifies (about 591,000 instructions) and is booted by
`lkl/host.c`. **Linux boots and passes every S2-hosted marker while
confined:** 36 of 40 host operations installed, `Run /init`, forwarded
uname (`Linux 6.18.0+ lkl`), getpid 1, a 2-second nanosleep with no heap
growth, and halt.

- **Four host gates.** The only host code the image is meant to reach is the
  four gate bundles: exit, console write, monotonic clock and halt. That
  rests on the verifier being sound; the two 2026-12-06 reviews found eight ways
  past version 1's verifier, all now refused (`REVIEW-20261206.md`). Threads,
  locks, timers and the allocator all run inside the compartment, and the
  96 MiB arena and every thread stack are compartment memory.
- **Pointers are checked.** The console gate writes only buffers lying
  wholly inside the region. The harness asks it to print host memory, and
  the host refuses.
- **Gate returns are untrusted.** A gate returns through the same masked
  return as compartment code, because its return address sits in
  compartment memory.
- **Cost.** A gate round trip, including the clock read, takes 16 ns. The
  whole run takes the same wall time confined as unconfined (2.05 s against
  2.02–2.10 s), but that run is dominated by the 2-second sleep, so it is
  not a throughput benchmark.

**GCC 16 quotes every symbol name** in Intel syntax (`"fb_num":`,
`call "fb_num"`), so a symbol can never be read as a register name; GCC
15 does not. The rewriter first missed quoted function labels, so those
entries were not bundle-aligned. A call through a function pointer, rounded
down to a bundle start, then landed in the code before the function. The
verifier correctly passed that image, because a wrong target inside the
region is still confined. The confined boot ran into the heap and faulted
inside the region. Quoted labels are now handled, and `test/test_rewrite.py`,
run by gate C0, checks both forms.

One compiler flag was added for this: `-fno-ipa-ra`. Without it, GCC's
interprocedural register allocation assumes a callee leaves r11 alone. The
rewritten return uses r11, so a value kept there across a call was lost
(the first boot faulted in `__next_mem_range`). The fault stayed inside the
compartment.

## Limits (version 1)

- **The build is not inside the compartment.** The compartment contains the
  code at run time. Compiling and linking it runs with the builder's rights:
  hostile C can embed any file the build can read (`.incbin`) and print it
  later through the console gate. Build untrusted sources only where the
  build cannot read anything secret.

- **Own decoder, still Python.** The verifier decodes the code itself with
  `x86dec.py` and reads the ELF file itself; binutils is no longer trusted.
  The decoder is checked against objdump on every instruction of the Linux
  images (`test/decoder_diff.py`) and on millions of random byte strings
  (`test/decoder_fuzz.py`), but that is testing, not proof. Where objdump
  and the CPU could disagree, the decoder refuses the encoding.
- **Hosted only.** C0 runs in an ordinary Linux process, not at ring 0
  inside O-core.
- **Fixed gate set.** The four gates are written by the loader into fixed
  bundles. Adding a host operation means a new bundle and a new checked
  host function.
- **Faults are not yet recoverable.** A fault ends the whole compartment;
  the host survives, but the Linux instance does not restart itself.
- **Recompiled code only.** Binary-only code cannot be compartmented this
  way.
- **No DMA confinement.** A device's DMA is not confined by any CPU-side
  mechanism; that needs the IOMMU.
