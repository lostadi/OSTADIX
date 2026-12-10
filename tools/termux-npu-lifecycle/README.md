# Termux NPU idle residency patch

This patch repairs the existing Ostadix voice helper's NPU model lifecycle. An
enabled service now keeps its private scheduler available without loading the
model at boot. Explicit work loads the pinned native model, runs one job at a
time, and unloads it after two idle seconds. A request preparation call has a
30-second window; starting actual work consumes that window. Status is passive.
CPU helper residency and saved enablement are unchanged.

The deployed Pixel 10 Pro / Tensor G5 Gemma 4 E2B profile released approximately
3.79 GiB when unloaded. Its NPU admission requires at least 4.5 GiB MemAvailable,
including the existing 512 MiB reserve and margin. Admission is checked before
allocation under the scheduler's reservation lock. Missing or insufficient
memory fails queued work as not dispatched, leaves the service healthy and
idle, and never automatically retries it. This measured profile policy is
`LiteRTEngine.minimum_available_kib`; review it for other models/devices. It is
a preflight, not a guarantee against unrelated later memory use.

## Reproduce and inspect

Python 3.10+ and the standard `patch` utility are required. The seven reviewed
original Python source/test files are included in `baseline/`, so reconstructing
and reviewing this change does not require a private device path or archive.
Their original SHA-256 values, all eight final file identities, and the patch
hash are in `manifest.json`. The originals come from the existing owned helper
deployment recovered from its November 20, 2026 source archive; no upstream Git
revision was available. No weights, model configuration, runtime history,
credentials, live service state or device-specific evidence are included.

```sh
python3 tools/termux-npu-lifecycle/reconstruct.py --output /tmp/npu-reviewed-source
python3 tools/termux-npu-lifecycle/reconstruct.py --verify-deployment /path/to/ostadix-voice
```

Reconstruction creates a new directory and verifies exact output hashes. It
never installs or starts anything. Running the helper and regression tests
uses the complete source and offline test closure now published at
[`apps/termux-npu-helper`](../../apps/termux-npu-helper/README.md), including its
conversation protocol, assistant/coordinator, agent, worker, optimizer and fake
fixtures. Real inference additionally requires the separately pinned native NPU
model/runtime artifacts declared there. These eight files are an adapter patch, not a standalone replacement
for that deployment or its dependencies. Apply only to the matching original
hashes, preserve the ordinary app ownership/private state, and retain source
backups before updating a stopped helper. Do not overwrite histories or model
profiles. Restore the previously enabled service through its supported API.

## Memory reservation protocol

The existing Unix socket remains in the private helper state directory, mode
0600 under a 0700 directory. Both peers enforce the same UID with SO_PEERCRED.
No new cross-app socket access or root capability is introduced here.

The authenticated assistant host coordinates external Nano use through:

* `reserve_external(request_id, pid, start_ticks, boot_id)` returns an opaque
  32-hex `lease`, `residency: "idle"` and `boot_id`, after native unload.
* `external_reservation()` returns `null` or the persisted identity and lease.
* `release_external(lease)` returns `{"released": true}` for the exact lease.

The host must first authenticate the actual AICore process and boot identity,
and acquire the reservation before any external model allocation. A different
active reservation, loading model, active job or existing queued job rejects
admission without interrupting work. The same request/process/boot tuple is
idempotent. Later helper jobs may queue, but cannot load or run while reserved.

The reservation is durably saved before a grant and survives helper/host
restarts. It has **no time-based expiry**. A timeout, disconnect or caller
cancellation does not establish native cleanup. Only verified complete native
cleanup or a trusted checker proving that the original process/boot is dead
may authorize release. Unknown identity remains blocked. The helper itself
does not invoke root; the separately reviewed authenticated host owns the
fixed process-identity checker and recovery monitor. No raw lease token is
included in passive service status.

## Validation

The focused `tests/test_idle_residency.py` exercises passive status, serialized
work, fresh engines after unload, admission failures without replay, durable
reservation/restart behavior, malformed metadata, protocol rejection and a
real same-UID socket roundtrip. The existing NPU tests cover explicit request
preparation, cancellation, memory threshold boundaries, and unknown memory.
Run these with the full matching helper as its ordinary app account:

```sh
python -m unittest discover -s tests -p test_idle_residency.py -v
python -m unittest discover -s tests -p test_npu_runtime.py -v
python -m unittest discover -s tests -p test_npu_chat.py -v
```

The fake-engine tests do not establish hardware inference or simultaneous
model residency. Native validation must serialize the two models through the
reservation protocol and retain the existing available-memory guard.
