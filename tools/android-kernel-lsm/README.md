# Built-in Ostadix inode guard

Experimental kernel source, initially unqualified on the phone. This is the
native LSM alternative to `../android-kernel-guard`; it requires a rebuilt
kernel and a tested boot/recovery path. Building this directory is not a phone
installation or evidence of complete Ostadix kernel residency.

The tested stock revision disables function tracing. Its arm64 Kconfig also
excludes ftrace call-ops when `CONFIG_CFI_CLANG=y`, preventing BPF LSM direct
trampolines even if function tracing alone were enabled. This implementation
registers ordinary built-in LSM hooks and preserves CFI, SELinux, module
validation and the existing BPF configuration.

## Policy and lifecycle

The `inode_permission`, `file_permission` and `mmap_file` hooks deny access to
registered inodes unless all four kernel real/effective/saved/filesystem UIDs
are `GLOBAL_ROOT_UID`. Other LSM denials and DAC continue to apply. An immutable
table holds references to up to 16 explicitly supplied regular-file/directory
inodes; the production controller must select and validate the five intended
root-private Ostadix targets. No path lookup or sleeping occurs in a hook.

Root-only `/sys/kernel/security/ostadix/control` implements the fixed-width
ioctl interface in `ostadix_lsm.h`. Every open and ioctl rechecks all four UIDs,
including operations on a passed descriptor. `SET` accepts only an inactive
policy. `CLEAR` unpublishes it and waits for existing hook readers. A policy
mutation must supply the current status generation; stale `SET`/`CLEAR`
requests fail with `ESTALE` under the same update lock, so cleanup cannot
silently clear another administrator's replacement policy. A policy
retains its inode references after provisioning descriptors close and after
the controller exits; it lasts until explicit clear or reboot. Hook code itself
is built into the kernel. Boot policy provisioning still needs a qualified
administrator startup hook, and initial startup has an inactive policy.

The policy covers new searches/opens, subsequent read/write permission checks
on already-open descriptors, and new mappings. Existing mappings, metadata,
ioctls, and rename/unlink through an unprotected parent remain outside these
three hooks. It does not defend against an administrator. Path replacement
requires clear and re-provisioning; references prevent inode reuse while active.
Counters reset for each policy and count only denials reached by these hooks.

## Integration

Obtain the complete Android common tree at commit
`91d825611104e75e1a9e0e0f6b25580eddb68828`, with its declared build dependencies.
Then apply the reviewed overlay:

```sh
python3 tools/android-kernel-lsm/apply_overlay.py /path/to/common --check
python3 tools/android-kernel-lsm/apply_overlay.py /path/to/common
```

The script checks the relevant upstream integration-file hashes and refuses
unrecognized existing files. A Git checkout additionally requires the exact
commit; an extracted archive requires separately retained source provenance.
It modifies source only. Enable `CONFIG_SECURITY_OSTADIX=y` and append
`ostadix` to the existing `CONFIG_LSM` list. Preserve existing security options;
a boot-time `lsm=` override must also include `ostadix`. Do not disable CFI or
SELinux to make a build or test pass.

The overlay does not supply the full device build closure, matching vendor
modules, a boot image, or a flashing recipe. The pinned common tree names
Android clang `r510928`; a build using another compiler is separate evidence.
Runtime qualification must cover mixed UIDs, passed control descriptors,
preopened files, unrelated inodes, mappings, rejection paths, two policy
cycles, controller exit, clear, and the actual reboot startup path. QEMU
execution validates that guest and configuration; phone support requires
independent tests on the compatible phone kernel.

## Reproducible validation and candidate build

`build_qemu.py all --kernel-source /path/to/common --output /path/to/new-output`
builds the small ARM64 VM configuration with Clang 19, CFI and shadow call
stacks, then runs the controller tests under QEMU TCG. On an ARM64 host, it
requires Clang/LLD 19, a static C library, QEMU system ARM64, make, flex, bison
and bc. `controller-test --reuse-build /path/to/prior-output` rebuilds only the
controller and initramfs, verifies the prior kernel/config hashes and unchanged
kernel overlay, and retains the original build provenance. Each output must
be a separate directory. The recorded VM run in `validation/` passed 248
checks; its configuration and execution remain separate from the phone.

The production controller provides `activate`, `status`, `clear` and
`self-test`. Activation selects the two root-private directories and three
executables under `/data/adb/ostadix/kernel`; `status` validates their current
ownership, permissions, link counts and inode identities against the installed
policy. A stale path or replaced executable is an unsuccessful status result.
Self-test uses disposable fixtures and refuses to replace an existing policy.

`build_candidate.py --output /path/to/new-output` runs on an x86-64 Linux
builder using the pinned Android r510928 compiler. The manual GitHub Actions
workflow **Android kernel candidate** runs this recipe. The builder also needs
the AArch64 GNU userspace development libraries and linker for the original
configuration's userspace link probes and UAPI header tests; these libraries
are not linked into the kernel. Source acquisition
fetches the exact pinned Git commit, verifies a clean checkout and records its
tree identity. The profile's archive digest identifies the separate historical
VM-build download; the candidate does not admit a generated archive whose bytes
differ from that pin. The profile retains
the observed original configuration and public GKI signing certificate. Only
the new LSM setting, appended LSM name and additional trusted public key change;
unexpected configuration changes fail the build. The original GKI symbol-list
declaration determines the unsigned module allowlist. The build preserves
CFI, shadow call stacks, pointer authentication, SELinux, module protection,
module versions and BTF, and retains full vmlinux type information for review.
The original release string is retained for compatibility; the manifest marks
the changed source as an unqualified candidate. No boot image or device write
is produced. Newly generated signing private keys and rebuilt modules are not
published or substituted for the retained device modules.

`package_boot.py --kernel Image --candidate-build build.json --tools AOSP_TOOLS
--lz4 LZ4 --output NEW_DIRECTORY` creates an unsigned v4 envelope for offline
inspection of that exact candidate. The selected original boot profile has an
empty ramdisk and command line. The tool verifies the pinned AOSP mkbootimg
sources, compresses the selected Image with legacy LZ4, checks its complete
decompression roundtrip, and validates the resulting header, payload and
padding. Output `boot.unsigned-unqualified.img` has no AVB footer or GKI
certificate tail. It is not an authenticated or device-qualified boot image;
bootloader admission and a tested recovery path remain separate requirements.
The tool has no flashing, slot-changing or policy-activation operations.

Before considering that candidate for a device, `module_abi.py capture` can
inventory the exact selected GKI, vendor and boot modules. Each input uses
`--modules gki=/path/to/modules`, `vendor=...` or `boot=/path/to/module.ko`;
directory inputs select immediate `.ko` files, so alternative page-size
subdirectories require their own explicit profile. `compare` accepts the
inventory, candidate `Module.symvers` and `candidate-vermagic.json`. It checks
declared CRCs, namespaces, the original loader's version-magic rule and missing
version entries, resolving dependencies against candidate vmlinux plus the
actual retained module exports. Rebuilt modules cannot supply missing exports.
Comparison receipts hash all three inputs. This does not establish dynamic
lookup, type-layout, signature or GPL-only admission, recovery or boot behavior.
Missing version records remain failures needing further qualification.

`boot_modules.py` adds providers from original `vendor_boot` and
`vendor_kernel_boot` v3/v4 images or their gzip backups. Supply both images with
`--image`, the previous `--base-inventory`, a pinned `--lz4` executable,
`--module-directory lib/modules`, `--page-size 4096`, and `--runtime-profile`
pointing to retained kernel-release and page-size observations on its first
two lines. `--output` must be a new file. The parser checks fragment extents,
CPIO names and checksums, records every fragment/member hash, and requires the
selected directory's `modules.load` entries to resolve. Alternative directories
remain in the result. Identical duplicate providers retain their provenance;
conflicting module bytes fail. Run `module_abi.py compare` on the combined
inventory. Directory selection and a complete load list do not establish
bootloader selection, module admission or device boot compatibility.

`module_admission.py` checks the original module bytes against the pinned
kernel loader's GPL-only export and GKI symbol-protection rules. It supplements
the CRC comparison with export classes, first-license selection, propagated
proprietary taint and necessary signature conditions. Use the combined inventory,
candidate build manifest/config/symbol tables, pinned kernel source files and
the original module directories or boot images. A signature marker remains
unknown authentication. Missing exports and conflicting protection requirements
remain failures; custom SukiSU loading and actual load order are separate.

`module_signatures.py` independently checks the complete signed subset of that
inventory. Supply `--inventory`, `--candidate-build`, `--image`, `--system-map`,
`--certificate`, `--module-dir` and a new `--output` file. It locates the exact
public certificate as a DER entry within the candidate's builtin certificate
list, then verifies each original module's detached signature using only that
certificate. Additional certificates in an input PEM bundle cannot authorize
another signer. The result is offline OpenSSL evidence; it does not execute
the candidate kernel's verifier or qualify runtime module admission or boot.

The separate [candidate verifier VM evidence](validation/candidate-signature-vm-20261209.json)
records the exact candidate Image authenticating all 74 original signed modules
and rejecting two separately hashed, one-byte tampered copies. The observer
recorded each genuine verifier return and successful `sig_ok` store before
injecting a fatal return to force cleanup. No module reached ELF loading or
initialization. This QEMU experiment retains its earlier failed attempts and
independent review; ordinary module admission and phone boot remain unqualified.

`btf_abi.py --original running-kernel.btf --candidate vmlinux --output result.json`
uses `bpftool` to compare every original named BTF record and its recursively
referenced types, including cyclic pointers, member offsets, sizes, function
signatures and qualifiers. Producer-assigned type IDs may differ. It records
new names and rejects removed names, changed duplicate counts or changed type
graphs. The comparison is intentionally exact, including parameter names;
differences need review. Input and tool hashes are bound to the result. BTF
does not describe every source type or symbol, and this additional static
evidence does not waive module-version, dynamic lookup, CFI or runtime checks.

`symbol_names.py snapshot --kallsyms captured-kallsyms --output original.json`
retains kernel-owned names and symbol kinds in their original order, with input
hashes and without runtime addresses. Module-attributed entries are excluded;
an unattributed entry after the module boundary is rejected. Then
`symbol_names.py compare --original original.json --system-map System.map
--output comparison.json` checks exact names, kinds, duplicate counts and the
ordered first-match groups used by the
[pinned SukiSU loader](https://github.com/SukiSU-Nova/SukiSU-Nova/blob/645ef9860b9b7f900bb5d1b27e224f2c311d39c0/userspace/ksuinit/src/lib.rs).
This additional check permits new unrelated names but retains missing, changed
or ambiguous groups as failures. Equal names cannot establish function-body,
type, CFI or runtime compatibility; unversioned imports remain unqualified.

Run the candidate input and negative provider checks with:

```sh
python3 -m unittest discover -s tools/android-kernel-lsm -p 'test_*.py'
```

Primary implementation references:
[arm64 Kconfig](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/arch/arm64/Kconfig),
[BPF trampoline attachment](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/kernel/bpf/trampoline.c),
and [LSM initialization/dispatch](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/security/security.c).
