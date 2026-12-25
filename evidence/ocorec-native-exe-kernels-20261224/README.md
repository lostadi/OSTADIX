# Native executables on kernels that no test host has

Recorded 2026-12-24. The executables of `ocorec --emit exe` have no libc and no
loader, so all they need from a system is its kernel: how it maps the file,
what it leaves on the first stack, and its system calls. The test hosts have
only a few kernels. `boot.py` boots others in QEMU, runs the programs of the
acceptance suite there, and compares what each prints and how it ends with the
values that the suite computes itself.

| File | Content |
|---|---|
| `boot.py` | Downloads the kernels, checks their SHA-256 sums, builds the initial file system, boots and compares. |
| `maps.oc` | A program with a mutable static that prints its own `/proc/self/maps`. |
| `kernels-kvm.json` | x86-64 kernels on a Core i7-6800K, under KVM with QEMU 10.2.1. |
| `kernels-hvf.json` | AArch64 kernels on an Apple M1 Max, under macOS's hypervisor with QEMU 11.1.4. |
| `kernels-tcg.json` | All eleven kernels in QEMU 8.2.2 without a hypervisor. |
| `SHA256SUMS` | Hashes of everything in this directory. |

Under a hypervisor the processor itself executes the kernel and the programs.
Without one, everything is emulated.

All 15 programs passed on every kernel:

| Kernel | Pages | On the processor | Emulated | Data and stack |
|---|---|---|---|---|
| x86-64 3.13, 4.4, 4.15, 5.4 (Ubuntu) | 4 KiB | yes | yes | `rwxp` |
| AArch64 4.4, 4.15, 5.4 (Ubuntu) | 4 KiB | yes | yes | `rwxp` |
| AArch64 6.12 (Debian) | 4 KiB | yes | yes | `rw-p` |
| AArch64 6.12 (Debian) | 16 KiB | yes | yes | `rw-p` |
| AArch64 6.8 (Ubuntu) | 64 KiB | no | yes | `rw-p` |
| RV64 5.4 (Ubuntu) | 4 KiB | no | yes | `rw-p` |

The last column is what `maps.oc` saw. The executables have no `PT_GNU_STACK`
header. Linux before 5.8 takes that as a request to make everything that an
x86-64 or AArch64 process can read executable as well.

The programs are the 45 executables of the bundle whose fingerprint is
`7cf6ae64b0251ba70d756dc80564727cbbaf513d2a988409608a791f677f9646`. The
reports have the SHA-256 sum of every program and every kernel package.

```sh
python3 tests/ocorec_native_exe_acceptance.py build --ocorec target/debug/ocorec --bundle /tmp/exe-bundle
python3 evidence/ocorec-native-exe-kernels-20261224/boot.py --ocorec target/debug/ocorec \
    --bundle /tmp/exe-bundle --work /tmp/kernels --accel tcg --report /tmp/kernels.json riscv64-5.4
```
