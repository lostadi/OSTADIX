# Evidence for executables made from typed machine operations

Recorded 2026-12-24 for commit `16b976ac`. The
[qualification record](../../docs/OCOREC_NATIVE_EXE_QUALIFICATION.md) says what
this shows and what it does not. "The published compiler" is that of
`a9402c27`, the last commit before this change.

| File | Content |
|---|---|
| `x86_64/`, `aarch64/`, `riscv64/`, `macos/`, `x86_64_vm/` | `report.json`, every check of `tests/ocorec_native_exe_acceptance.py` on that host. |
| `artifacts.sha256` | The 45 executables of the acceptance bundle, the assembly kept beside them, and the manifest. All five hosts produced these same 93 files. |
| `whole-programs-gnu-2.42.txt`, `whole-programs-gnu-2.46.txt` | The output of `compare_with_gnu.py`. Version 2.46 was there for x86-64 and RV64 only. |
| `encoders-llvm18.txt`, `encoders-llvm21.txt` | The verdict counts of `tests/ocorec_native_exe_encoder_diff.py` with LLVM 18.1.3 and 21.1.8. |
| `names.txt` | The output of `names.py`. |
| `same-output.txt` | The output of `same_output.py` with the published compiler and this one. Of the 12 differences 8 are `names.oc`, whose names are in quotes now, and 4 are longer messages. |
| `random-blocks.txt` | The output of `random_blocks.py a9402c27 400000 1`. |
| `compile-cost.txt` | The output of `compile_cost.py` with release builds of the published compiler and this one, on the Core i7. |
| `deliberate-defects.txt` | Changes made to the compiler on purpose, and the tests that noticed them. |
| `review.md` | The reports of the independent review. Their paths belong to the reviewer's temporary directory, which is not kept. |
| `*.py` | The programs behind the files above. Each says at its top what it does. |
| `SHA256SUMS` | Hashes of everything in this directory. |

The hosts:

| | x86-64 | AArch64 | RV64GC | macOS |
|---|---|---|---|---|
| CPU | Intel Core i7-6800K | Neoverse N2, GitHub's `ubuntu-24.04-arm` virtual machine | Ky X1, Orange Pi RV2 | Apple M1 Max |
| System | Linux 7.0.0-56-generic | Linux 7.0.0-1020-azure | Linux 6.6.63-ky | macOS |
| Pages | 4 KiB | 4 KiB | 4 KiB | compiles only |

`x86_64_vm` is an x86-64 virtual machine with qemu-user 8.2.2, GNU binutils 2.42
and LLVM 18.1.3. All builds use the pinned rustc 1.97.1, without optimization
except for `compile-cost.txt`.
