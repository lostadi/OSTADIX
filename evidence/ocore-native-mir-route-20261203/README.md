# The NativeIR to MIR route on three ISAs: the evidence run of milestone M1

3 December 2026. Commit `496328ce` of branch `native-mir-route-m1`.

This is the record of one run. It has not been independently reviewed, and
the milestone is not called qualified.

## What the milestone is

A verified pure-integer NativeIR module is lowered to a published
`ocore-mir-v1` document, which the existing O-core MIR backend then emits for
the module's own ISA. `ocorec --native-route mir` selects that route; the
earlier emitter stays the default. Nothing here concerns memory, floating
point, calls into a runtime or any other part of NativeIR; the audit refuses
modules that use them.

## What was run

`scripts/check_ocore_native_mir_route.py`, four times, from a clean tree at
that commit (clean before and after): once plainly, once with `--self-test`,
once with `--corrupt-reference` and once with `--calibrate`. `ocorec` and the
interpreter example were built from commit `32a92d02`; between that commit and
this one only the route check, its unit tests and its pins changed. Every tool
was equal to its pin in
`tests/fixtures/ocore_native_mir_route/tool-pins.json`.

| Tool | Version | SHA-256 |
| --- | --- | --- |
| `ocorec` |  | `f7a66c52a23a49945bb38844dd0f7dc9957959c975073d389ab1e4964bb2a93a` |
| the interpreter example |  | `24687f637e49dda652fff6719630b373bd4b3186a47cafb8b518984313c54731` |
| `clang` | Ubuntu clang version 21.1.8 (6ubuntu1) | `412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932` |
| `ld.lld` | Ubuntu LLD 21.1.8 (compatible with GNU linkers) | `6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c` |
| `qemu-aarch64` | qemu-aarch64 version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.3) | `532b2c75f44749d4c6db3e5f578a76488bfcd7a261289a89675d2ced24a0bd3c` |
| `qemu-riscv64` | qemu-riscv64 version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.3) | `c837c333af8ecc4459abc1a44ecca4e32c18d10ffac70e37dd3aa9e9d2442dc1` |
| the LLVM library of the import |  | `ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09` |

The machine: Intel(R) Core(TM) i7-6800K CPU @ 3.40GHz, Ubuntu 26.04.1 LTS,
kernel 7.0.0-44-generic, Python 3.14.4. The x86-64 lane ran natively. The
AArch64 and RV64GC lanes ran under user-mode emulation, not on hardware.

| Run | Exit | Seconds |
| --- | ---: | ---: |
| plain | 0 | 364 |
| `--self-test` | 0 | 29 |
| `--corrupt-reference` | 31 | 113 |
| `--calibrate` | 0 | 368 |

Exit 31 is what the corrupted-reference run must end with.

## What the plain run found

The corpus is digest=23e74f17ddadfd67 cases=997646 traps=1584. The Python
reference, which is the only source of expected values, gave the digest the
manifest commits to, and the interpreter gave the same.

| ISA | Lowered and verified | Objects | Execution | The MIR route against the reference | The earlier emitter against the reference | Challenge vectors |
| --- | --- | --- | --- | --- | --- | --- |
| x86-64 | 135 of 135 | 135 attested, 135 bound | native | 331,935 values and 528 traps, 0 mismatches | 331,927 values and 528 traps, 0 mismatches | 6,728 compared, 0 mismatches |
| AArch64 | 135 of 135 | 135 attested, 135 bound | emulated, qemu-aarch64 user-mode | 331,935 values and 528 traps, 0 mismatches | 331,927 values and 528 traps, 0 mismatches | 6,728 compared, 0 mismatches |
| RV64GC | 136 of 136 | 136 attested, 136 bound | emulated, qemu-riscv64 user-mode | 332,192 values and 528 traps, 0 mismatches | 332,192 values and 528 traps, 0 mismatches | 6,791 compared, 0 mismatches |

- "Lowered and verified" counts the modules of families 1 to 10 that the route
  admitted, out of those offered to it on that ISA.
- An object is attested when the check's own attestation has gone through its
  eight steps with the object's receipt. The receipt names the MIR route and
  carries the digests of the module, the object, the kept assembly and the
  compiler; the document it embeds passes the guard scan and the check of the
  plain MIR door; that door's assembly of the document equals the kept
  assembly; the check's own assembler turns the assembly into a byte-identical
  object; a second run of the route gives the same bytes; and the object
  differs from the earlier emitter's. An execution is bound when every
  function of the attested object sits in the linked executable with the same
  code bytes.
- Challenge vectors are drawn after the link, with expected values from the
  reference that are on disk only as a commitment until the run is over. The
  executed carrier computed the module's functions on inputs that did not
  exist before the link; it rules out a carrier that replays recorded results.
  They do not establish that the computation used the attested object rather
  than another implementation of the same functions: with substituted tools
  that remains the job of the tool pins.
- The coverage gate: each of the 20 rules of the lowering ledger was exercised
  by an executed vector on each ISA.

## Controls

- Wrong target: 6 attempts to compile a module for an ISA other than its own.
  Neither route produced an object for any.
- Refusals: 226 modules that the route must refuse, each refused with the
  codes expected of it and with no object. The audit census over the whole
  corpus admitted 427 and refused 232, none invalid.
- Importer-captured modules (family 10): 3, one for each ISA, with no failure.
  In-tree corpora through both routes (family 11): 6 programs and 18 leaf
  modules, with no failure.
- Bypass controls (`--self-test`): 51 controls over the three ISAs, each
  ending as declared. They include a receipt of the other route, a missing or
  stale receipt, a changed input, object or assembly, a changed compiler, a
  module the audit does not admit, a document with a guard removed, an
  executable whose code was substituted or altered after attestation, and a
  carrier that replays recorded results.
- Mutants (`--calibrate` and the plain run): the twelve declared mutants,
  planted in the lowered documents as `mutants.json` declares (nine at all
  their sites in a module at once, three at selected sites or pairs), 2,002
  instances over the three ISAs. 1,395 were killed by execution, 37 by the
  static guard scan alone, and 570 survived: with the mutant planted, that
  module's vectors give the results they give without it. For every mutant on
  every ISA the outcome is the one `mutants.json` declares (0 differences):
  each is killed by execution in at least one module, except the removed
  zero-divisor guard on AArch64 and RV64GC, where the backends trap on a zero
  divisor themselves and only the scan sees the edit.
  `calibrate/calibration.json` has the observed matrix beside the declared
  one.
- Corrupted reference: 10 expected values of the reference were altered. The
  run reported exactly those, on both routes and the interpreter, and ended
  with exit 31.
- A replaced tool: given a working copy of the pinned LLVM library with one
  byte appended, the plain run is red on the pin alone
  (`llvm-library-negative.txt`; made once by the author, outside the four
  runs).

## What is retained

For the plain run: its report, summary, tool identities, every command with
its exit status, and the outcome of every mutant instance. For the self-test
and the corrupted-reference run: report and summary. For the calibration:
summary and the observed mutant matrix. `run-record.json` has the commit, the
state of the tree, the exit and time of each run, and a SHA-256 manifest
digest of every file each run wrote, in total and for each top-level
directory.

The files themselves (receipts, lowered documents, objects, assembly,
executables and per-vector results, about 2.7 GB for the four runs) are on the
machine that made them and are not published. Putting them in the project's
artifact store is left to the maintainer.

## What this does not establish

- The AArch64 and RV64GC results are from `qemu-user` emulation and rest on
  the emulator's pin. With that pin replaced, an emulator stand-in that
  computes every answer itself would pass.
- The corpus is constructed: generated refinement families, one
  importer-captured module for each ISA and the in-tree corpora the audit
  admits. Agreement on it is not agreement on every admitted module.
- Only pure-integer modules. Everything else is refused by the audit, and the
  refusals are tested only as refusals.
- The route check has known weaknesses that its own unit tests do not catch:
  the execution challenge disabled for all but one module, and attestation
  step 5 removed, both pass them. The mutant engine checks a guard's shape
  less strictly than the declarations describe. The register-table drift check
  of the design is not implemented.
- The Rust tests of the route step leave rules untested: an audit that planted
  45 defects in it found 16 that no test noticed.
- No job in continuous integration runs the route check or its unit tests yet.
- The tool pins are the digests of one build machine. The LLVM library pinned
  is that of the Rust 1.97.1 toolchain for x86-64 Linux.
- No reviewer has checked this run, the recipes against the NativeIR contract,
  the strength of the oracle or the bounds of these claims. Until one has,
  nothing here is more than the author's own run.
