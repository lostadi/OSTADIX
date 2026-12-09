# Phone integration validation — 2026-12-09

This record separates source validation, actual Android execution and untested
system claims. It describes the reviewed Pixel 10 Pro (blazer), Tensor G5,
Android 17 API 37, firmware
`google/blazer/blazer:17/CP3A.261005.005/16271449:user/release-keys`, running
`6.6.127-android15-8-g91d825611104-ab16252310-4k`. It does not qualify other
firmware/package identities; the extension rejects unknown combinations.

## Source and isolated checks

The complete helper is published with a manifest covering 143 files plus the
manifest itself. Its `SOURCE_MANIFEST.json` SHA-256 is
`a9668fdb7541010840f35127842d59f2b914c37779038063ccc44a624800fe7b`.
Its [validation record](../apps/termux-npu-helper/VALIDATION.json) records an
isolated Debian AArch64 source copy under UID 65534 with Python 3.13.5,
GCC 14.2.0 and Node 22.23.5. The Python suite ran 1118 tests with two optional
root-only PixelForge skips. Six protocol tests exercised the real native C host
compiled against a deterministic API stub; the browser tests also passed. These are offline checks,
not evidence of NPU hardware or a secure privileged PixelForge deployment.

All 473 tracked O/O-core sources were classified and parsed as expected using
the installed native `O` and `ocorec`: zero failures and zero programs executed.
The host suites passed six execution tests and ten residency tests; installed
identity/permission diagnostics passed their 12 Python regression tests. The
provisioning tool passed 18 root filesystem tests, including a parent-directory
rename/symlink race and an interrupted second-file write. Its real Android
read-only check reported `ready` without changing configuration bytes, inode,
mtime, owner or mode. Its FD-based SELinux-label fallback was tested separately
on a temporary file and cleaned up.

Independent reviews covered the helper source/dependency closure, original
notices, exact source manifests, extension identity and caller checks, bounded
receiver lifetime, and provisioning destination-directory handling. Private
credentials, signing keys, service state, proprietary APKs and model binaries
are excluded from the publication.

## Actual phone results

Canonical checkout access, terminal execution, authenticated HTTPS execution,
Android AppFunction execution and the authenticated Ostadix node were restored
and tested. The existing power worker was repaired without changing its policy.
The standalone helper was restored from its owned sources and tested on the
actual Tensor G5 runtime. It remains enabled and unloads its native model while
idle; enabling it does not enable the microphone or voice UI.

All 191 files referenced by the recovered Nano model manifest were readable as
the real AICore UID and SELinux domain. The restored manifest SHA-256 is
`6da067e6ab2f75db43f2c0f25e09becfe0e99b984ea781a02f5da94424375d18`.
The isolated final lazy-loader run answered `4`, completed session/model/runtime
cleanup and closed all 191 descriptors in 7.49 seconds. Its minimum observed
MemAvailable was 2,290,620 KiB; measured demand was 3,124,104 KiB. This is a
measured workload, not a guarantee against unrelated application allocations.
That isolated run followed prior model tests with warm filesystem caches. These
timings are not cold-boot benchmarks or a controlled loader comparison.

The standalone Gemma model and Nano could not safely remain resident together
under the measured workload. The implementation therefore reserves residency
before Nano allocates, queues helper work, and releases only after confirmed
cleanup or exact process-death proof. The 512 MiB memory watchdog remains in
force. Lowering it was not used to make a test pass.

Attempt G proved the complete handoff with Google naturally cached/frozen.
The reviewed foreground-priority broadcast delivered the reservation request;
Nano answered `4`, completed native cleanup and closed all 191 descriptors
before releasing its lease. A real Gemma `6 * 7` job stayed queued with no engine
while the lease was held, then returned `42` and automatically unloaded. The
helper ended enabled, supervised and idle with no reservation, engine, active
job, queued job or error. The native portion took 20.115 seconds with minimum
MemAvailable 2,688,744 KiB, and the model manifest was restored exactly.
Native/NPU memory reclamation can lag cleanup: immediately after helper idle,
MemAvailable was 3,191,632 KiB and later recovered above 6.4 million KiB. Both
admission guards therefore still check available memory before a new allocation.

That paired proof used extension APK SHA-256
`dd3d901a63a49076ba67c5afe03d2b9e46356996124e128eb4d77e79107332b6`
and source identity
`df7940620416daa5225b03ea1595f9b2fff9d621fdb81a38654e960a5f0ffb87`.
The final follow-up changes only the full-queue rejection path to finish its
receiver without making a potentially blocking Binder reply on the main thread.
The waiting caller's deadline remains fail-closed. The paired workload above
exercised the normal path, not queue saturation.

The final installed extension APK SHA-256 is
`a17404ffe202df22116815bbfac36945a6c252b1a8ec119e6a4038d96736125e`,
with source identity
`c42d01cbaa6f625d2ff90862cfca697d2c418cab7fbdbf64fba354a3f2f67877`.
It passed all nine JVM suites and all 42 installed identity, configuration and
permission checks. Its real production Google-to-AICore transport test completed
in 22.873 seconds: Google UID 10191 called AICore UID 10173, Nano answered `4`,
all native resources and 191 descriptors were closed, and the residency lease
was released. The diagnostic setting was restored afterward. This test used
the background production transport and did not open or qualify the Gemini UI.
On that same final artifact, valid-looking residency requests sent with real
root UID 0 and shell UID 2000 were explicitly rejected because neither is the
required AICore caller identity. No reservation or model allocation resulted,
and helper state and the original Nano manifest remained unchanged.

The device tests ran in a temporary maintenance window with the policy-paused
host and supervisor resumed by exact process identity. After testing, both
original processes were returned to their recorded stopped state under the
existing screen-off/Doze policy. Power-group configuration bytes were unchanged.
Final passive checks found the helper enabled, running, supervised and idle,
with no engine, reservation, active/queued work, errors or restarts. Available
memory was 6,599,144 KiB. This verifies the restored state; it does not promise
host availability while the user's power policy deliberately pauses it.

## Retained failed checkpoints

An initial native run produced the right answer but crossed the memory watchdog
during cleanup. That run did not qualify cleanup; later isolated runs did.
Attempt D exposed AICore's denied network socket permission. Attempt E then
exposed cached-process broadcast deferral. Attempt F confirmed that requesting
`DEFERRAL_POLICY_NONE` alone still deferred delivery on this Android build.
D/E/F stopped before native allocation, closed all 191 descriptors and restored
the exact model manifest. No queued helper inference was dispatched by these
failed attempts.

Late E and F broadcasts could still obtain a reservation after the waiting
client timed out. The reservation remained held. The broker later recovered it
only after the root-owned checker proved that the original AICore PID/start-time/
boot identity had exited. This recovery was measured without manually clearing
the lease. A timeout or an unknown process state is never treated as proof of
released native memory.

## Kernel scope and remaining acceptance

The static native probe executed its bounded transient eBPF program in the
running kernel, distinguished a selected synthetic child from an unrelated
child, and independently verified object cleanup. The static process identity
checker passed 17 real pidfd cases and read the actual AICore identity. Both
installed tools are root-owned and root-only; ordinary Termux access was denied.
They use no app-writable dynamic loader or runtime search path.

This qualifies the tested administrator tools and transient kernel access. It
does not place the full Ostadix runtime permanently in kernel space, establish
exclusive ownership against other root contexts, or qualify a new kernel/OS
image. SELinux remained enforcing. No boot image was written and no reboot test
was performed. A complete onscreen Gemini UI/MCP interaction remains unqualified;
transport tests do not establish that result. The user's foreground activity
and drafts were preserved.

## Subsequent persistent guard experiment

The [experimental kernel guard](../tools/android-kernel-guard/README.md) was
built natively with GCC 14.2.0 and clang 19.1.7. Its embedded CO-RE object uses
three LSM hooks and a frozen exact-inode policy. The static PIE has no ELF
interpreter or NEEDED/RPATH/RUNPATH entries. Final executable SHA-256:
`3dd5b6b083351cee92bce9b05075ff15568e5684a0ded1121ef34deb11e2d15c`;
guard source identity:
`498c63f94720de27f1a9653beac2e69afcbf3f2f7f2d47af39e5bb8cc1067506`.
The running BTF digest was
`04515fa0e4023f6e5954d546bf0db29856dbcc3e4ffae68eb4233cb83f8e9c75`.

The actual Android host-namespace test passed all 14 pre-attachment controls,
including ordinary UID 65534 and effective-root processes with a non-root real
or filesystem UID. The programs loaded, but the first `inode_permission` LSM
attachment failed with kernel `ENOTSUPP` (524). The executable returned failure
without timing out and removed every fixture. **The intended 82-case enforcement
suite did not complete; no successful enforcement result is claimed.**

Independent read-only BPF enumeration confirmed that all named programs, maps
and links were gone after deferred reclamation settled. SELinux stayed enforcing.
An earlier candidate had the same retained failure; a final durability fix to
the disabled-marker handling did not change the kernel limitation.

The running kernel sets `CONFIG_BPF_LSM=y` but disables
`CONFIG_FUNCTION_TRACER`. At its exact source revision,
[`register_fentry()` falls back to architecture text patching](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/kernel/bpf/trampoline.c#205),
and the [arm64 implementation rejects ordinary kernel-function text](https://android.googlesource.com/kernel/common/+/91d825611104e75e1a9e0e0f6b25580eddb68828/arch/arm64/net/bpf_jit_comp.c#2268).
This explains the measured failure; additional userspace privileges do not
provide the missing kernel mechanism.

The reviewed service/controller and startup-hook source are published as an
experiment for a future compatible kernel. No production guard executable or
startup hook was installed, and no boot image, tracing configuration or SELinux
policy was changed. `/data/adb/ostadix` was tightened from root:root 0755 to 0700;
its parent was already root-private. Existing native administrator tools remain
installed. Full kernel integration, enforcement lifecycle and reboot persistence
are still unqualified.

## Omerge deployment

`~/.local/bin/omerge` is installed in ordinary Termux with its complete 24-file
source closure. The final installed source identity is
`a5ff5dfe6a29b84b9069372cef8300d89ab6c2f14ad452710202fdffcaaee54e`.
Its doctor and import help run as the actual app UID/domain. Signed Debian
BusyBox staging executed native AArch64 code and returned the expected `42`
marker. A separate native PRoot fixture exercised the production guest command
path as host UID 10402 with apparent guest UID zero; this was not a Gentoo build.

The explicit package-name backports allowlist staged libelf 0.196 from four
authenticated releases. The static archive matched the independently linked
prerequisite byte-for-byte. Actual Termux APT rejected tampered metadata with
`BADSIG` and an unknown-only signer with `NO_PUBKEY`; neither produced a valid
signature marker. Independent checks passed 43 Omerge tests and ten carrier
tests, with two preexisting optional carrier skips. All 117 tracked HTML exports
were regenerated or checked using the pinned renderer.

Gentoo setup verified its ARM64 stage and repository snapshot, then stopped
before extraction: its 2,871,365,632-byte estimate plus a 1 GiB reserve exceeded
the 2,583,863,296 bytes available at that check. Downloads remain available;
no Gentoo source package or O0–O2 build gate passed on this phone. The
[sanitized Omerge record](../tools/omerge/validation/android-arm64-20261209.json)
contains artifact hashes, tool versions, signature negatives and exact limits.
