# RV64 O10 G-stage authority-switch primitive

This is a narrow first native RISC-V step, not M3 parity or a deployable
ISO. The O-core policy in `runtime/riscv64/o10_stage2.oc` admits an aligned,
in-range Sv39x4 root PA and implemented VMID width only if a trusted monitor
has established all four capability/authority prerequisites:

- bit 0: the RISC-V H extension exists;
- bit 1: running in HS with firmware allowing G-stage CSR/fence operations;
- bit 2: Sv39x4 is supported;
- bit 3: monitor owns the hart/VMID and has validated the entire new root
  mapping and backing-page authority.

The flags are **not** hardware discovery or authorization tokens. They must
never come from a guest or from an optimistic CPU model string. Missing
prerequisites are explicit refusal without entering the assembly carrier.
The current fixture establishes the H-present bit from M-mode `misa` and
uses a specific QEMU virt configuration for the remaining premises. On
physical hardware, discover the actual ISA and establish legal HS access,
mode/VMID WARL behavior, memory ownership and serialization before allowing
any switch. A hart that has RV64GC but no H extension cannot run this G-stage
backend. That does not rule out software virtualization or hosted O10.

`rv_o10_stage2_replace` validates the inputs, then calls a native H carrier.
The carrier compares the expected old hgatp with the live CSR, orders
page-table writes, invalidates local G-stage translations, installs the
new hgatp, again invalidates local translations, and checks WARL readback.
A stale expected hgatp causes no write. If readback rejects the request,
the old CSR is restored and checked; failed restoration is fail-stop.
The primitive serializes one physical hart only and globally invalidates
its G-stage translation cache; it does not implement remote TLB shootdown.
Expected hgatp equality is not O10 generation identity and cannot prevent
ABA reuse. Bind the call to the separate checked O10 domain generation and
quiescence protocol before integrating it into a real monitor.

Reproduce on Linux (built ocorec, clang, LLD, LLVM nm/objdump and QEMU
system-riscv64 required):

```sh
python3 scripts/check_ocore_rv64_o10_stage2.py --ocorec target/release/ocorec --output rv64-stage2.json
```

The hosted fixture tests O-core policy against independent arithmetic and a
simulated CSR carrier (refusal, bounds, stale, rollback status). The
freestanding fixture enters actual emulated HS mode, builds two Sv39x4 roots
with distinct host physical pages for the same GPA and VMID, reads the
first via HLV.D, rejects a stale replacement, switches to the second and
back, and observes the corresponding data. A second QEMU boot explicitly
disables H and enters ordinary S-mode; it must refuse before touching
any H-specific instruction. QEMU is not physical board evidence. The
fixture has no OpenSBI/Linux/Plan 9 guest, no real guest execution, no
live namespace reference migration, no remote shootdown, no full O10
withdraw/rejoin or replay gate. Physical Orange Pi H availability is
unverified; no board is changed by this harness.
