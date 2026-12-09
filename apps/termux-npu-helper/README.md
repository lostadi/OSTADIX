# Ostadix Termux helper

This directory contains the complete owned Python helper and its source/test
closure, recovered from the November 2026 project archive and updated with the
reviewed December 2026 NPU lifecycle. It includes the native LiteRT host source,
its deterministic protocol tests, optional Android speech bridge source, browser
assets, and helper clients. Importing modules or running the offline tests does
not load a model, record audio, enable a service, or change Android permissions.

The helper is enabled but unloads its NPU model when idle. An explicit job loads
it on demand; one queue serializes work, and two idle seconds release native
memory. Status is passive. Persisted, non-expiring external reservations exclude
Nano and standalone model residency. The authenticated host integration is in
`../../scripts/ostadix_appfunction_host.py`; the kernel process-identity reader is
in `../../tools/android-kernel-probe/`. A timeout is not evidence that Nano has
released memory. Only verified cleanup or proven owner process death releases
that reservation through the host.

The measured Tensor G5/Gemma profile requires at least 4.5 GiB MemAvailable before
standalone allocation, checked while the queue/reservation lock is held. Failure
leaves the service healthy and idle and marks the job not dispatched; it does not
retry automatically. This profile policy needs review for another model/device
and cannot guarantee that unrelated apps will not subsequently consume memory.

## Offline tests from a fresh checkout

Use Linux, Python 3.11 or newer and a C compiler (`CC`, default `cc`). The Python
implementation and these tests use the standard library only. No pip download,
model, Android SDK, private configuration, credential or running daemon is needed.
Run as an ordinary user. Tests that require the optional root PixelForge launcher
skip in this environment; same-UID daemon tests refuse to start a daemon as root.

```sh
cd apps/termux-npu-helper
python3 -m unittest discover -s tests -p 'test_*.py'
python3 runtime/npu/test_resident_protocol.py
```

The native protocol test compiles the **real owned host** with a deterministic
stub implementing the supplied Apache-licensed C API headers. It does not link
Google's binary runtime or establish hardware inference. Optional browser logic
tests require Node.js 18 or newer: `node tests/test_ui.cjs`.
`tests/integration_*.py`, `probe_codex.py`, and `evaluate_local_agent.py` are
explicit live diagnostics, not part of the offline discovery command. They need
their actual external services and must not be mistaken for offline fixtures.

## Build and configure the actual NPU backend

The validated execution environment is ordinary Termux on Android AArch64 with
Google Tensor G5 vendor runtime support. Debian/chroot execution and an arbitrary
Android NPU are not equivalent. Install Termux Python and clang. Obtain the
separately licensed LiteRT-LM v0.16.0 C API 0.1.0 release and LiteRT v2.2.0 Tensor
dispatch archives using the exact URLs, sizes and SHA-256 hashes in
`runtime/npu/prerequisites.json`. Verify the archives before extraction. Preserve
their license/notice files alongside the extracted runtimes.

Extract the matching C API archive under `runtime/npu/c_api-0.1.0/` and dispatch
archive under `runtime/npu/dispatch-2.2.0/`; their required library paths appear
in `examples/npu-model-profile.json`. The two C API headers and their license
are included for offline native tests, with original copyright notices intact.
No native library or model weights are included in this repository.

```sh
sh runtime/npu/build_resident.sh
sha256sum runtime/npu/litert_npu_resident
```

The native build is Android-specific and links the separately acquired C API
library; `CC` may select the matching Android compiler. Build output hashes depend
on the exact toolchain. The prerequisite manifest records the observed deployed
binary identity as provenance, not as a promise of byte-identical rebuilds.

Acquire the exact model revision and SHA-256 specified in the example profile
under its upstream terms. The model is a separate 3,113,545,589-byte Tensor G5
compiled Gemma 4 E2B artifact. Copy the example to
`runtime/npu/model-profile.json` and replace only the explicit
`REPLACE_WITH_REVIEWED_BUILD_SHA256` placeholder with the reviewed native build
hash. Verify every pinned model/library hash and keep the relative paths inside
`runtime/npu/`. The runtime rejects missing files, incorrect identities, unexpected
fields, path escapes and unpinned native hosts; it has no automatic CPU fallback.
Do not copy another phone's private service state or lease file.

As the normal Termux user, explicitly enable this helper after provisioning:

```sh
python local_service.py --enable \
  --state-dir "$HOME/.local/state/ostadix-voice-npu" \
  --manifest "$PWD/runtime/npu/model-profile.json"
python local_service.py --status \
  --state-dir "$HOME/.local/state/ostadix-voice-npu" \
  --manifest "$PWD/runtime/npu/model-profile.json"
```

Healthy idle reports `on_demand=true`, `residency=idle`, `ready=false` and no
`engine_pid`. Enabling this compute service does not launch the voice UI. The
same commands with `--disable` stop it; status never enables it. Existing jobs,
history and user preferences live in private state, outside the source tree.
Do not install the root optimizer or boot hook merely to run these tests.

## Optional clients and external backends

The full voice/browser client source is included so the original imports and
unit tests are reviewable. For an explicit text-only UI use `python launch.py
--text /absolute/workspace`; audio requires the separate Android bridge and user
permission. The default voice-oriented launcher may start recording, so it is
not part of helper provisioning or verification.

`android_voice/README.md` documents its build-only recipe. It does not include a
signing key or install/grant permissions automatically. Codex, Gemini, the native
O/MCP pair, CPU llama.cpp models, and PixelForge are optional external providers;
their adapters do not imply those providers are installed. `setup_local_model.py`
contains pinned CPU source/model recipes, invoked only explicitly. The PixelForge
root host requires separately provisioned conversion/runtime assets and a
root-owned `/data/adb/ostadix-pixelforge/deployment.json` with the documented path
fields in `examples/pixelforge-deployment.json`; these paths are examples, not a
copy of a private machine. Those optional providers are not required by the NPU
service or offline tests. The legacy optional PixelForge root launch path is
**not security-qualified by this publication**: its Termux Python interpreter
and standard library are app-writable despite isolated-mode flags. It requires
a separately reviewed root deployment with a trusted interpreter/dependency
chain before privileged use; source presence does not establish a secure
installed closure. No optional root host is installed by this package. Existing
root grants are not granted by this package.

## Source and licensing

`SOURCE_PROVENANCE.json` records the recovered source hashes before the small
publication portability changes; `SOURCE_MANIFEST.json` records published bytes.
Owned helper sources are part of the containing OSTADIX project; see the repository
`LICENSE`. No original helper-specific license file was present in the recovered
archive. `THIRD_PARTY_NOTICES.md` identifies the unchanged Google C API headers and
their Apache 2.0 license. External models/runtime releases retain their own terms;
this package neither redistributes them nor changes their attribution.

The historical reproducible eight-file lifecycle patch and exact baseline remain
in `../../tools/termux-npu-lifecycle/`. This complete source tree is the fresh-
checkout path; it does not depend on a private live helper directory.
