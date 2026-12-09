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
| Native kernel capability probe and read-only process identity checker | [android-kernel-probe](../tools/android-kernel-probe/README.md) |
| Original helper files, exact lifecycle patch and reconstruction hashes | [termux-npu-lifecycle](../tools/termux-npu-lifecycle/README.md) |

## Dependencies and installation order

Build the repository's Ostadix tools and Android terminal using their declared
toolchains first. The extension build requires the terminal's exact seven-file
native closure, Android platform/build tools, a JDK, and the pinned libxposed
API AAR. It checks every native hash before packaging and runs eight JVM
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

Configure the private helper, existing HTTPS host, and AICore residency client
using a dedicated random credential. Preserve the separate execution credential
and TLS pin. The Android app's configuration belongs to its actual installed
UID and SELinux app label; the helper socket and state remain private to its
ordinary app account. Run the permission checker after deployment. Source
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
extension build runs the JVM suites; ART reflection probes and real native
inference require the separately installed reviewed phone dependencies.
Synthetic tests, actual native inference, Google-to-AICore transport, a complete
Gemini UI turn, and full OS boot are distinct acceptance results.
