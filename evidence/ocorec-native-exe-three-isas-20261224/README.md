# Evidence for `ocorec --emit exe` on x86-64, AArch64 and RV64GC

Recorded 2026-12-24 for commit `294118cd`. The
[qualification record](../../docs/OCOREC_NATIVE_EXE_QUALIFICATION.md) says what
this shows and what it does not.

| File | Content |
|---|---|
| `x86_64/`, `aarch64/`, `riscv64/` | `report.json`, every check of `tests/ocorec_native_exe_acceptance.py` on a host with that CPU, and `measurements.jsonl`, the output of `measure.py` there. The first line of a measurement file names the CPU, kernel and tools. |
| `artifacts.sha256` | The executables, retained assembly and manifest of the acceptance bundle. All three hosts produced these same 57 files. |
| `hello.*.txt` | ELF headers, bytes and disassembly of `hello` for each target, by GNU readelf and objdump 2.42. |
| `whole-programs.txt` | The output of `compare_with_gnu.py` for all three targets, with GNU as and ld 2.42. |
| `encoders-llvm18.txt`, `encoders-llvm21.txt` | The verdict counts of `tests/ocorec_native_exe_encoder_diff.py` with LLVM 18.1.3 and 21.1.8. |
| `deliberate-defects.txt` | Changes made to the writer on purpose, and the tests that noticed them. |
| `review.md` | The report of the independent review. Its paths belong to the reviewer's temporary directory, which is not kept. |
| `measure.py`, `exeprobe.c`, `compare_with_gnu.py` | The programs behind the files above. |
| `SHA256SUMS` | Hashes of everything in this directory. |

The hosts:

| | x86-64 | AArch64 | RV64GC |
|---|---|---|---|
| CPU | Intel Core i7-6800K | Neoverse N2, GitHub's `ubuntu-24.04-arm` virtual machine | Ky X1, Orange Pi RV2 |
| Linux | 7.0.0-56-generic | 7.0.0-1020-azure | 6.6.63-ky |
| Pages | 4 KiB | 4 KiB | 4 KiB |
| Build | release (debug gives the same artifacts) | debug | debug |

All builds use the pinned rustc 1.97.1.
