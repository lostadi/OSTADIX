# Android Nano residency setup

This recipe connects the reviewed AICore extension, existing pinned loopback
host, and [Termux NPU helper](../apps/termux-npu-helper/README.md). It prevents
the two owned models from allocating concurrently. It does not grant AICore
network permission, change SELinux policy, flash firmware, or reboot the phone.

This is a one-time authorized administration tool: run the reviewed script with
a trusted Python interpreter, from a checkout whose source you have reviewed.
Do not execute an app-writable replacement as root.

Prerequisites are an authorized Android root session, Python 3, the reviewed
extension matching the installed Google/AICore packages and firmware, an already
working execute-O host with its existing TLS certificate, and the updated NPU
helper enabled in its idle state. Install the updated
[`scripts/ostadix_appfunction_host.py`](../scripts/ostadix_appfunction_host.py)
through the existing reviewed
[`ostadix_assistant_service.py install`](../scripts/ostadix_assistant_service.py)
workflow before provisioning: an older host does not implement the residency
endpoint. Preserve its private configuration and existing execute-O credential.
The helper must expose its existing private
same-UID control socket and persisted reservation API. Keep model assets in the
original AICore context. Build and test the read-only process identity checker
using [its source recipe](../tools/android-kernel-probe/README.md#read-only-process-identity-checker).
Use the actual device ISA and declared static toolchain, inspect the ELF, run
its synthetic child tests as root, then install the reviewed executable as
`/data/adb/ostadix/kernel/ostadix-process-identity`, owner root, mode `0700`.
The `adb`, `ostadix`, and `kernel` directories must be root-owned and not writable
by another UID. Record the executable's SHA-256; a hash from another compiler
build is not an interchangeable identity. The host's fixed root bridge must be
able to invoke this exact checker; the checker accepts only numeric process
identity arguments and an optional boot UUID, and cannot signal processes.

Supply paths from your deployment configuration. `GOOGLE_FILES` and
`AICORE_FILES` are the actual installed packages' `files` directories;
`NPU_STATE` is the Termux-owned private helper state directory. `HOST_CONFIG`
is the existing private execute-O host JSON. Do not put token values in these
variables or the shell command line. Run Python in Android's mount namespace
with `/system/bin/cmd`, `stat`, and `chcon` available.

```sh
python3 scripts/configure_nano_residency.py --check \
  --host-config "$HOST_CONFIG" --google-files "$GOOGLE_FILES" \
  --aicore-files "$AICORE_FILES" --helper-state "$NPU_STATE" \
  --checker-sha256 "$REVIEWED_CHECKER_SHA256"
```

The default and `--check` are read-only: they create no directory, credential,
or configuration. Output is only a redacted state. The check derives installed
application UIDs, validates private ownership, SELinux contexts, regular files,
and the root checker's hash and protected parents. Symlinked or hardlinked
configuration, mismatched partial state, and a changed execution identity are
rejected. `ready` means configuration consistency, not a live inference test.

To provision, give a new backup directory beneath an existing root-owned `0700`
directory. Backups contain credentials: keep them private and out of git.

```sh
python3 scripts/configure_nano_residency.py --apply \
  --host-config "$HOST_CONFIG" --google-files "$GOOGLE_FILES" \
  --aicore-files "$AICORE_FILES" --helper-state "$NPU_STATE" \
  --checker-sha256 "$REVIEWED_CHECKER_SHA256" --backup-dir "$PRIVATE_BACKUP"
```

The installer creates a separate scoped bearer without printing it, writes the
Google credential and host configuration atomically as `0600`, preserves their
app ownership/contexts, and preserves every unrelated host field, including the
execute-O bearer, port, certificate, and key. Running it again on consistent
state makes no changes. A legacy AICore-private residency credential requires
explicit `--migrate-aicore`: its bytes are backed up, the scoped bearer is
rotated, and the obsolete app copy is removed after the new pair is written.
Google and the host are the only credential holders afterward. Destination
directory file descriptors remain pinned throughout writes, replacement,
labeling and cleanup, so renaming a parent or replacing its pathname with a
symlink cannot redirect privileged writes into another directory.

Each file replacement is atomic; the two files are not one filesystem
transaction. An interrupted apply can leave partial configuration. It fails
closed: `apply_incomplete` with `changed: null` means writes may have occurred
and requires inspection of the private backups before retry. A rejected
read-only preflight reports `changed: false`. Do not
reload services while provisioning. Rerun `--check`, then perform the deployment's
normal scoped host reload and refresh only the idle owned extension processes
as necessary. This tool never stops, restarts, or signals any process itself.

Verify the old execute-O credential cannot reserve residency, and the new
residency credential cannot execute O. Verify any retired credential is rejected.
With the helper enabled but idle, run a bounded harmless Nano request under the
existing memory/thermal watchdog and queue one helper job only after its lease
is confirmed. Retain proof that the helper stays unloaded until Nano session,
model, runtime and file descriptors are closed, then that the helper completes
and returns to idle. Test the authenticated Google-to-AICore route separately.
A timeout or lost response retains the lease; only completed native cleanup or
exact checker proof of the recorded owner's death permits release. Restore any
temporary power-maintenance state after testing. Never lower watchdogs to make
a capacity test pass.

The 18 portable filesystem regression tests require an authorized root test
environment, because they exercise ownership, anchored privileged writes and
partial-failure recovery. They use temporary synthetic files; they do not
provision a phone or require Android. Run them only with the reviewed test
source and trusted Python interpreter:

```sh
python3 -m unittest discover -s tests -p test_configure_nano_residency.py
```
