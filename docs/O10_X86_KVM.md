# x86-64 hosted KVM O10 lifecycle fixture

This is an initial architecture-specific qualification path, not the native
OKernel Intel VMX implementation. It uses the existing O-core O10 codec and
single-writer executor compiled to x86-64 machine code, plus a bounded Linux
KVM fixture in C. It does not change the AArch64 M3 implementation.

The fixture admits only one built-in eight-byte guest image and a 64 KiB
private memory allocation per guest, with one vCPU per domain and two slots
total. The payload increments a word in its own private guest RAM, then emits
an I/O exit. Two independent KVM VM file descriptors, vCPU file descriptors,
and memory mappings let the verifier test actual guest execution while
replacing one guest. No arbitrary image or host device access is accepted.

The hosted dispatcher is a test-only binding for create, start, withdraw,
restore, destroy and stat. Its small local state vocabulary, fixture image ID,
and synchronous restore-to-running policy are not the qualified AArch64
M3 transport policy. Namespace binding, leases, Linux/Plan 9 boot, cross-guest
references, device isolation, and the full eight-domain qualification are
not implemented here; unsupported requests return EUNSUPPORTED rather than
pretending to realize them.

To run on Linux x86-64 with permission to use KVM and a built OCOREC compiler:

```sh
OCOREC_BIN=/path/to/ocorec python3 scripts/verify_o10_x86_kvm.py --receipt /tmp/o10-x86-receipt.json
```

The receipt records platform, CPU flags, compiler and source hashes, commands,
raw stdout/stderr, and artifact hashes. Exit 77 is an explicit unsupported
result. All other nonzero exits fail verification. This runner is deliberately
opt-in; a generic CI runner without KVM cannot establish the claim.

In the positive path, the verifier checks exact sequence replay (no second
dispatch), old-generation Tstat/Tstart/Twithdraw/Trestore/Tdestroy rejection,
distinct memory, actual guest I/O exits and counters, closure of the withdrawn
VM resources, untouched survival of the peer, restore from immutable bytes
with all remaining RAM zero, and slot reuse with a new generation. An
unapproved image and an unsupported namespace bind are rejected.

This establishes a hosted hardware-virtualization lifecycle substrate. The
existing x86 OKernel AMD SVM/NPT kernel probes remain separate. Bare-metal
Intel VMX/EPT support still requires qualified VMX controls, architecture
specific guest state, second-stage mapping and teardown, interrupt handling,
and the actual O10 monitor integration. KVM may use CPU virtualization with
software-assisted page-table or real-mode execution; no VMX/EPT or NPT-specific
claim is inferred from this fixture.
