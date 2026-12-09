# Android kernel access probe

This utility checks whether an administrator can execute a bounded Ostadix eBPF
program in the running kernel. It selects one synthetic child process leader,
counts its exit once, and proves that an unrelated child exit is ignored. It
closes every BPF descriptor after the test. It does not pin objects, install a
background service, change boot images, change security policy, or put the O
runtime in kernel space. A successful probe does not qualify a replacement OS
or an arbitrary kernel module.

`self-test` requires effective UID 0 and the kernel's existing BPF permissions.
The program accepts no external BPF code, paths, process targets, or commands.
The BPF verifier checks the program; its only writes update a private counter.
The test creates two child processes and waits for them. All descriptors also
close automatically if the process is terminated.

## Build and run

Build on a matching native Linux ISA with a C compiler, Linux BPF headers, and
the static C runtime development files installed:

```sh
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -static-pie \
  -o ostadix-kernel-probe probe.c
readelf -d -l ostadix-kernel-probe
```

Require a static PIE with **no `PT_INTERP`, `DT_NEEDED`, `RPATH`, or `RUNPATH`**
before installing. The tested artifact is native AArch64, compiled with GCC
14.2.0 and glibc 2.41 in Debian, then executed directly on the Android host.
This avoids loading an interpreter or library from an app-writable directory.
An ordinary Termux dynamic build can contain a Termux library search path and
does not meet that installation requirement.

Copy the reviewed artifact into an existing administrator-controlled storage
tree, retaining root ownership and mode `0700` for the directory and binary.
Check every parent directory, the resolved executable, and its hash; a
root-owned file under an app-writable parent is insufficient. The tested
Android installation uses `/data/adb/ostadix/kernel`. It is not setuid and does
not grant root to an application. Use an existing authorized root context:

```sh
/data/adb/ostadix/kernel/ostadix-kernel-probe self-test
```

Exit 0 and `passed: true` require the unrelated count to be zero, the selected
count to be one, and all descriptor closes to succeed. Invalid arguments exit
64; a nonroot caller exits 77 before creating objects. A syscall, verifier, or
test failure exits nonzero. The JSON's `settled_cleanup_verified: false` is
intentional: kernel destruction can be asynchronous. Enumerate the program
and map IDs separately before and after, waiting for deferred destruction,
before claiming settled cleanup. Names are `ostadix_probe`, `ostadix_sel`, and
`ostadix_exits`; identify exact IDs when other instances are present.

## Qualification and ownership limits

Actual Android-host execution passed on Pixel 10 Pro, AArch64, Android 17,
kernel `6.6.127-android15-8-g91d825611104-ab16252310-4k`, with SELinux enforcing.
The selected-child and unrelated-child checks passed. This is an on-demand
kernel capability test, not a persistent installed kernel service or a claim
of exclusive control of Android's kernel. Other authorized root contexts
remain privileged. Keep local device evidence and sensitive state outside the
shared repository.

The independent device review also verified ordinary Termux read, write,
execute, directory-open, and create attempts all fail with `EACCES` at the
installed destination. A separate unprivileged copy returned 77. Program/map
ID enumeration confirmed settled destruction after the transient test. A
cleanup regression checks that reaping a failed child clears its stored PID
before any later cleanup can signal it:

```sh
cc -O2 -Wall -Wextra -Werror -o test_reaping test_reaping.c
./test_reaping
```

This regression launches only its own synthetic children and needs no root or
BPF access. Keep assertions enabled when compiling it.

Removing the installed utility directory removes this tooling. No reboot,
module unload, pinned-object removal, or boot-image rollback is needed because
the utility retains no kernel objects after each test completes.

## Read-only process identity checker

`process_identity.c` supplies narrow liveness evidence for the model residency
coordinator. It never signals a process or changes a policy. Build and install
it with the same static-runtime and root-ownership requirements:

```sh
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -static-pie \
  -o ostadix-process-identity process_identity.c
```

Its exact interface is:

```text
ostadix-process-identity PID START_TICKS EXPECTED_UID [BOOT_ID]
```

Arguments are bounded unsigned decimal integers and, when supplied, a lowercase
UUID. The checker requires root before inspecting processes. It returns JSON
with `state`, `reason`, `pid`, `uid`, `start_ticks`, `boot_id`, `expected_uid`,
and `expected_start_ticks`. The observed UID/start fields can be null when no
identity could be read. `alive` requires matching real/effective/saved/filesystem
UIDs, the expected start time, and a live pidfd. Proc reads are bound to an open
process directory, so they do not follow a recycled PID pathname. `dead` requires
a different boot, absent PID, different start time, or exit readiness on the
matched pidfd. A read, parse, UID, or syscall error yields `unknown`.

Exit 0 means `alive` or `dead`; `unknown` exits 1, invalid arguments exit 64, and
nonroot invocation exits 77. Callers must validate the exit status and response
schema. An error or timeout is never death evidence. Record the returned boot
UUID on acquisition and require it on recovery: PID/start pairs alone do not
identify a process across reboots. Identity checks do not replace authentication
of the caller or authorize releasing somebody else's reservation.

Actual root pidfd tests cover a live child with spaces/newline/parentheses in
its name, UID mismatch, old start time, old boot identity, zombie and reaped
children, and malformed/overflowing arguments:

```sh
python3 test_process_identity.py ./ostadix-process-identity
```

The test requires root and launches only its own child. The installed checker
was also tested directly against the actual AICore process on Android, while
an ordinary Termux identity was denied access to its protected installation.
An unprivileged copy rejected the caller with exit 77.
