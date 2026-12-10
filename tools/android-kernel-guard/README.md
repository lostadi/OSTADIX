# Android Ostadix kernel guard

**Experimental; not active on the tested Pixel 10 Pro.** The native executable
builds and its programs load, but this phone's kernel rejects LSM attachment
with `ENOTSUPP` (524). `CONFIG_FUNCTION_TRACER` is disabled; the exact arm64
implementation cannot attach this trampoline to an ordinary kernel function
without the ftrace path. `CONFIG_BPF_LSM=y` alone does not establish support.
The disposable test fails, removes its fixtures and releases its BPF objects.
No production service or startup hook was installed. See the
[phone validation record](../../docs/android-phone-validation-20261209.md).

This experimental Android administrator service is designed to attach three eBPF LSM programs
to the running kernel. They supplement Android DAC and SELinux for five explicit
Ostadix directory/file inodes. The runtime, compiler, AI models and Omerge remain
userspace programs. This is not exclusive ownership of the kernel.

The selected paths are `/data/adb/ostadix`, its `kernel` directory, and the
`ostadix-kernel-guard`, `ostadix-kernel-probe` and `ostadix-process-identity`
executables in that directory. Root remains the administrator. Existing
KernelSU service startup is used; this component does not flash a boot image,
patch another process, change SELinux policy, or change Android system BPF pins.

## Policy and limits

- `inode_permission`, `file_permission` and `mmap_file` preserve prior denials.
  For selected inodes they allow only tasks whose kernel real, effective, saved
  and filesystem UIDs are all initial UID zero. Namespace-translated UIDs are
  not used as the root test.
- The target map is frozen before attachment and read-only to BPF programs.
  O_PATH references retain each inode for the entire attachment lifetime.
  Userspace `st_dev` is converted to kernel MKDEV encoding.
- New searches/opens, subsequent read/write permission checks on preopened
  descriptors, and new file mappings are covered. Existing mappings, metadata,
  ioctl operations and rename/unlink through an unprotected parent are not
  independently covered by these three hooks. Root-private DAC remains required.
- This does not protect against an administrator or another kernel component.
  Exit/crash closes the unpinned link FDs and detaches the supplemental guard;
  existing DAC and SELinux remain. No watchdog or hidden persistence is present.
- Replacing a selected path requires an explicit stop/start to register the new
  inode. `status` reports `policy_current:false` and fails if identities or
  private ownership/modes change. It does not silently follow replacements.

The implementation follows the upstream [BPF LSM attachment interface](https://docs.kernel.org/bpf/prog_lsm.html)
and [libbpf CO-RE model](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html).
On the tested kernel, [trampoline attachment](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/kernel/bpf/trampoline.c)
falls through to the [arm64 text-poke implementation](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/arch/arm64/net/bpf_jit_comp.c),
which rejects ordinary kernel-function text. A compatible reviewed kernel and
its boot/recovery qualification are prerequisites to activating this design;
changing userspace permissions cannot supply the missing kernel mechanism.

## Build

Build natively with a C compiler and static libc, clang with its BPF backend, readelf, Python 3,
and independently verified libbpf, libelf, zlib and zstd development archives.
The build pins the running kernel release and records the running BTF digest;
CO-RE relocations are resolved and verified when the program loads. This recipe
is not a matching kernel-module toolchain or evidence of whole-kernel support.

Use Omerge's signed Debian import to stage build prerequisites without installing
them globally. Consult `../omerge/README.md` for its exact origin/key configuration.

```sh
omerge import-deb --architecture arm64 \
  --package libbpf-dev --package libelf-dev --package libelf1t64 \
  --package libzstd-dev --package zlib1g-dev --package linux-libc-dev \
  --backports-package libelf-dev --backports-package libelf1t64 \
  --keyring /verified/debian-trixie.gpg --output /verified/staging
python3 tools/android-kernel-guard/build.py --prerequisite-root /verified/staging/root
```

Run package staging as an ordinary user. Use a new output directory; the keyring
must already contain exactly the three documented Debian 13 public keys.
The example selects native ARM64; x86-64 hosts use Debian architecture `amd64`.

Debian libelf 0.192 has an [upstream-reported incomplete static archive](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1102039).
Use `--libelf-root /separately/verified/root` to select a compatible complete
archive with its own retained signed-origin receipt. Do not work around missing
symbols by disabling checks or using app-controlled dynamic libraries.

The output includes an embedded BPF object, a static PIE executable with no ELF
interpreter/NEEDED/RPATH/RUNPATH, source/archive hashes and toolchain identity.
Build artifacts are ignored by Git. Retain distribution copyright and license
notices with redistributed static binaries; source files here are GPL-2.0-only.

## Qualify and install

Use an Android initial-root shell with its normal SELinux policy. Stage the
reviewed executable in a root-private directory and verify its SHA-256 before
execution. Run `ostadix-kernel-guard self-test` before attaching a live policy.
It creates only disposable fixtures under `/data/local/tmp`, tests ordinary and
mixed-root credentials, freezes the map, and exercises two attach/detach cycles.
Its fixture directory is deliberately accessible; live target permissions are
never relaxed for testing. Independently enumerate the named BPF objects before
and after testing to confirm settled cleanup, beyond the test's access controls.

The companion `verify.c` performs only read-only object enumeration and requires
root. Build it separately, review its hash and run it in the same Android host
namespace as the tested service:

```sh
cc -O2 -Wall -Wextra -Werror -static-pie \
  tools/android-kernel-guard/verify.c -o ostadix-kernel-verify
./ostadix-kernel-verify
```

Exit zero means inventory succeeded. Inspect `complete`, `errors`, the program,
map and link arrays, and SELinux fields. Name filters do not authenticate object
ownership; the snapshot is not atomic. Repeat after deferred reclamation settles
before concluding that the component's objects are gone.

For this installation `/data/adb`, `/data/adb/ostadix` and its `kernel` directory
must be real root:root directories with mode 0700. The three executables must be
root:root, mode 0700, single-link regular files. Record prior metadata before any
scoped change. The service refuses symlinked/private-boundary violations.

Copy the verified executable atomically to
`/data/adb/ostadix/kernel/ostadix-kernel-guard`, recheck its hash, and run:

```sh
/data/adb/ostadix/kernel/ostadix-kernel-guard start
/data/adb/ostadix/kernel/ostadix-kernel-guard status
```

Only after live qualification, install the reviewed companion
`99-ostadix-kernel-guard.sh` as a root:root mode 0700 regular file at
`/data/adb/service.d/99-ostadix-kernel-guard.sh`. Preserve any preexisting file
instead of overwriting it. KernelSU documents this [service startup interface](https://kernelsu.org/guide/module.html).
Manually executing the hook tests that launch path; only an actual reboot tests
boot persistence. A kernel release change deliberately refuses startup and
requires a newly reviewed build/test. The startup hook is included in the build
source identity.

`start` is single-instance and checks readiness; `run` stays in the foreground.
The root-private Unix control socket also checks peer UID. All commands require
real/effective/saved/filesystem UID zero. Ordinary apps receive no control API.
`status` succeeds only for a responsive matching-source service with three
attachments, current target identities and readable counters. A missing control
socket reports `active:null`; it is not proof that the kernel has no attachments.

## Stop and remove

```sh
/data/adb/ostadix/kernel/ostadix-kernel-guard stop
```

This creates and fsyncs `guard.disabled`, preventing the boot hook from restarting
the service. The response acknowledges a stop request; independently check
process/link disappearance for settled detach. `start` explicitly clears the
disabled marker and re-enables it. A later status failure by itself is not
detach proof.

To remove, first stop and verify detach, then remove only this component's
startup hook and executable. Preserve the existing probe/process-identity tools,
Android BPF pins and other KernelSU files. The disabled marker may remain as a
clear record that automatic startup was disabled. Restore prior directory
metadata only if still appropriate for the remaining root tools.

No reboot, verified-boot attestation, full Ostadix kernel residency or exclusive
kernel control is established by compiling or installing this guard.
