# Ostadix Android integration source

This checkout contains the owned phone integration, local model coordination,
and administrator tools. The canonical repository is
[`lostadi/OSTADIX`](https://github.com/lostadi/OSTADIX), with the shared mirror at
[`lostadi/ostadix-BM`](https://github.com/lostadi/ostadix-BM).

## Source map

| Component | Source and instructions |
| --- | --- |
| Android terminal, JNI runtime, AppFunction client | [android-terminal](android-terminal/README.md) |
| Reviewed Google/AICore extension, native lifecycle, residency client | [aicore-ostadix-extension](aicore-ostadix-extension/README.md) |
| Authenticated loopback execution and residency broker | [ostadix_appfunction_host.py](../scripts/ostadix_appfunction_host.py) |
| Host supervision and Android service management | [ostadix_appfunction_supervisor.py](../scripts/ostadix_appfunction_supervisor.py), [ostadix_assistant_service.py](../scripts/ostadix_assistant_service.py) |
| Installed identity, credential isolation and permission diagnostics | [check_assistant_permissions.py](../scripts/check_assistant_permissions.py) |
| Read-only configuration check and explicit private provisioning | [Nano residency setup](../docs/android-nano-residency-setup.md), [configure_nano_residency.py](../scripts/configure_nano_residency.py) |
| Native kernel capability probe and read-only process identity checker | [android-kernel-probe](../tools/android-kernel-probe/README.md) |
| Experimental eBPF LSM guard, currently blocked by this phone's kernel | [android-kernel-guard](../tools/android-kernel-guard/README.md) |
| Standalone package imports and ARM64 Gentoo/Termux support | [Omerge](../tools/omerge/README.md) |
| Complete owned helper, native host, optional clients and offline tests | [termux-npu-helper](termux-npu-helper/README.md) |
| Original helper files, exact lifecycle patch and reconstruction hashes | [termux-npu-lifecycle](../tools/termux-npu-lifecycle/README.md) |

## Dependencies and installation order

Build the repository's Ostadix tools and Android terminal using their declared
toolchains first. The extension build requires the terminal's exact seven-file
native closure, Android platform/build tools, a JDK, and the pinned libxposed
API AAR. It checks every native hash before packaging and runs nine JVM
regression suites. Keep the original signing key private when updating an
existing installation; a new key does not authorize replacing that package.

The extension also requires the exact firmware and installed package identities
listed in its gate. Unknown firmware/APK/signer combinations fail closed. The
Google and AICore applications, factory model assets, NPU runtime, and model
weights remain separately obtained prerequisites; they are not redistributed
in this source repository. A clone does not root a phone, supply a Vector
installation, or activate the module.

Install the static native process identity checker in an administrator-owned
tree before enabling the residency broker. Follow its README's ELF checks and
parent-directory ownership requirements. Build artifacts with an app-writable
dynamic loader or library search path are unsuitable for this root tool.

Configure the private helper, existing HTTPS host, and Google's residency bridge
using a dedicated random credential. AICore's network sandbox prevents direct
HTTPS calls: it sends a bounded Android message whose sender UID and package
are verified by the reviewed Google process. That process uses the pinned
loopback endpoint. The host independently verifies AICore's process identity.
These scoped broadcasts request foreground-priority delivery without opening
an activity. The relay finishes its receiver within eight seconds, including
queueing, identity checks and transport; a lost reply never authorizes native
allocation. Global freezer and power settings remain unchanged.
Preserve the separate execution credential and TLS pin. The bridge's private
configuration belongs to Google's actual installed UID and SELinux app label;
the helper socket and state remain private to its ordinary app account. Run
the permission checker after deployment. Source
identity includes both shared Java dependencies and absolute checkout paths,
so build and inspect using the same canonical path spelling.

## Model memory coordination

The helper remains enabled with its native engine unloaded while idle. Nano
must acquire a durable reservation before native allocation. Helper work can
queue while the reservation is held and runs after confirmed cleanup releases
it. Successful helper work unloads after its idle interval. The two models
are deliberately serialized because the measured device workload cannot keep
both resident with the required memory reserve.

Neither a timeout nor a disconnected client releases a reservation. The host's
recovery monitor requires the root-owned checker to prove the original
PID/start-time/boot identity has exited. Unknown identity retains the
reservation. Existing available-memory and thermal guards remain in force.

## Kernel scope

The native probe successfully executes a bounded, transient eBPF program in the
running kernel and closes its objects afterward. The separately installed
process checker reads process identity without signaling it. Both tools are
root-owned, root-only, and deny ordinary app access at their installed paths.

These are administrator tools and measured kernel access. They do not place the
Ostadix runtime permanently in kernel space, establish exclusive kernel
ownership, replace Android, or qualify a custom boot image. Other authorized
root contexts remain privileged. The tested phone kept SELinux enforcing and
its existing power policy. No boot image was changed and no reboot acceptance
test was performed.

The subsequent persistent LSM guard experiment loads its BPF programs but fails
attachment with `ENOTSUPP` (524): this exact kernel disables function tracing and
its arm64 trampoline cannot attach to the required ordinary kernel functions.
The failed test removes its fixtures and BPF objects; no guard service or boot
hook is active. Its reviewed source and negative qualification are retained for
a future compatible kernel. Existing root-only tools and SELinux remain in force.

## Omerge on the phone

The standalone installer supplies `~/.local/bin/omerge` with its complete owned
source dependency closure, without relying on an older installed `o` command
catalog. Run `~/.local/bin/omerge doctor` from ordinary Termux. Signed Debian
package staging works under that app account. ARM64 Gentoo uses native PRoot
because this kernel lacks user namespaces; PRoot is path translation, not a
security sandbox, and source builds refuse real/effective/saved root.

Gentoo setup verified its upstream archives but stopped before extraction when
the expanded-size estimate plus the 1 GiB reserve exceeded available storage.
The verified downloads are retained. Gentoo source-package compilation remains
unqualified until storage is available and the actual package gate passes.

## Portable checks

From the repository root, Python's standard library is sufficient for the host
and configuration regression suites:

```sh
python3 -m unittest discover -s tests -p 'test_appfunction_host.py' -v
python3 -m unittest discover -s tests -p 'test_nano_residency_host.py' -v
python3 -m unittest discover -s tests -p 'test_assistant_permissions.py' -v
python3 tools/termux-npu-lifecycle/reconstruct.py --output /tmp/ostadix-helper-review
```

The kernel tool README supplies native build and synthetic-child tests. The
complete helper README supplies offline Python, native-stub and browser tests
that need neither a private source archive nor a running phone service. The
extension build runs the JVM suites; ART reflection probes and real native
inference require the separately installed reviewed phone dependencies.
Synthetic tests, actual native inference, Google-to-AICore transport, a complete
Gemini UI turn, and full OS boot are distinct acceptance results.

The [dated phone validation record](../docs/android-phone-validation-20261209.md)
identifies measured results, retained failed attempts and remaining limits.
