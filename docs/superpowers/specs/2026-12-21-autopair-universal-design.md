# Universal auto-pairing: design addendum

Date: 2026-12-21. Branch `autopair-universal`, from `origin/master` at `2db037af`.
Base design: [TAILNET_AUTOPAIR.md](../../../TAILNET_AUTOPAIR.md) ("olink DRMN"),
reviewed at `e6bfcc5`, an ancestor of this branch. This document does not
restate that design. It records what changes, what is added, and the order of
the build. Where the two disagree, this document wins.

## Intent

Lee wants Ostadix to be a living mesh across all of his machines: each machine
joins and stays joined by itself, and the mesh is a button press away from
whatever device he is holding. Auto-pairing is the foundation, because manual
passcode pairing is the step that keeps the mesh from feeling alive.

Lee's direction, 2026-12-21: build the biggest and most universal version; he
left the choice of approach to the builder; capability and accommodation come
first; intrusiveness is acceptable; nothing may create roadblocks or stop
execution across the network; act autonomously.

## Goals

- Every machine Lee owns that can run `o-node` pairs with every other one with
  no human step after a one-time setup of that machine.
- The whole of TAILNET_AUTOPAIR.md gets built, in phases: the leaf allowlist,
  the `tailnet`, `ssh-key`, `owner-keys` and `ticket` credentials, the SSH
  transport, the worker, the listener, `o node autopair`, renewal, identity
  changes.
- Tailscale's userspace-networking mode is a first-class mode, not a later
  item. The base design deferred it under "Open questions".
- A device whose Tailscale client hides its local API, such as the Android
  app, still takes part, through a companion daemon (below).

## Anti-goals (failure even if it works)

- **Any regression in what already runs.** Existing passcode pairs keep
  working through the upgrade, including the host's five records (`a51`,
  `m1max-3`, `orangepirv2`, `x12`, and the phone, `ostadix-localhost-c1ab0519`).
  Placement, `octl node`, and project mesh runs never wait on auto-pairing.
- **Auto-pairing as a blocker.** Its failures are logged and retried with
  capped backoff. They never stop `o-node` serving, never refuse a connection
  that is admitted today, and never hold a lock that execution needs. The base
  design's fail-closed rules still apply to *new* trust decisions only.
- Widening who can run code on a node beyond the base design's policy.

## Constraints found on the devices (2026-12-21)

| Machine | Tailscale | Notes |
|---|---|---|
| debianmacmini (x86_64, MCP host) | 1.106.6, kernel mode, socket `/run/tailscale/tailscaled.sock` | `whois` works; `o-node serve` running; 5 passcode peers |
| pixel-10-pro (Android 17, root via SukiSU) | Tailscale app, address 100.112.11.91 | app hides local API |
| same phone, Termux | `tailscaled` 1.104.1, `--tun=userspace-networking`, socket `$PREFIX/var/run/tailscaled.sock` | **logged out**; no proxy flags in its runit `run` script |
| Termux sshd | port 8022 | base design's SSH transport reaches only port 22 |
| phone `o-node` | serving 0.0.0.0:7337, paired mode | node ID `ostadix-localhost-c1ab0519`; `o-node-wakelock` service holds a wake lock |

All 11 tailnet machines are owned by the same user, ID 2951375797450503.
Machines with `o-node` confirmed: debianmacmini and the phone; the host's peer
records name four more. The iPad, which runs iOS and can't run Ostadix's
`o-node`, is out of scope.

## Approaches considered (for the devices whose client hides its local API)

1. **Companion attestation.** A second, logged-in daemon on the device
   answers identity lookups by address. The traffic still goes over the
   app. Smallest change.
2. **Userspace mode, first-class.** The device's Ostadix node gets its own
   tailnet identity from a userspace daemon. Inbound connections arrive
   proxied on localhost and are attested by `whois` with address and port.
   Outbound connections go through the daemon's SOCKS5 proxy.
3. **Root Tailscale with a real network interface, replacing the app.**
   Native `whois`, but Android's per-app routing fights a non-system VPN.

**Chosen: 2 and 1 together, as one "attestation source" abstraction with three
backends** (native, userspace, companion), chosen by the builder per Lee's
"biggest and most universal". 3 is rejected: it risks breaking tailnet access
for every other app on the phone. Every node reports which backends it has,
and the worker uses every one that is available, so a device reachable both
through the app and through its own userspace identity pairs and serves over
both.

## Additions to the base design

### Attestation sources

A trait in `olink-drmn`, the source of every `tailnet` credential:

- `whois(remote: SocketAddr) -> Attestation`, plus status and a
  change-notification stream.
- **native**: local API socket, else the `tailscale` CLI. As in the base
  design.
- **userspace**: the same calls, but `whois` is given the full `address:port`
  of the proxied connection's peer, as userspace tailscaled requires. The
  listener binds localhost for connections the daemon forwards. Outbound
  connections to tailnet addresses go through the daemon's SOCKS5 proxy. The
  `run` script gains `--socks5-server=localhost:<port>`; the port is
  recorded in the node's config, not hard-coded.
- **companion**: used for connections that arrive over an interface the node
  does not control (the Android app's `tun1`). `whois` asks the companion
  daemon for the remote address. Rule 1 ("exact address") is checked
  against the companion's answer.

### Companion trust assumption (new)

The app's WireGuard authenticates the packet to a node key. The companion
maps the address to an identity from its own copy of the coordination
server's netmap. The two copies can differ for a short time after a machine
changes. Rules:

- The companion must be logged in as the same user as the device's primary
  client, compared by numeric user ID. Otherwise the companion backend is
  disabled and logged.
- When the companion has no answer for an address, the pairing is refused
  (not suspended), as with `whois unavailable` in the base design. It is
  retried by the worker.
- Records admitted through the companion are marked `via = companion` in
  `trust.json`. The sweep re-checks them on every netmap change the
  companion reports.

### Identity of a userspace node

The phone's Ostadix node now has a second tailnet address (the userspace
daemon's), next to the app's 100.112.11.91. Peers' records keep the pins, so
a node reachable at two addresses is one Ostadix node with two tailnet stable
node IDs. The record holds a list of bound stable node IDs, not one. Base
design "Identity changes" applies per bound ID.

### SSH transport ports

The SSH transport and the `ssh-key` host-key probe take a port from, in order:
the peer record, a LAN discovery hint, then 22. Termux nodes advertise 8022
in their discovery hints. This settles the base design's open question about
SSH port and account for the port; the account name follows the same order.

### Non-blocking guarantees (expands "Failure behavior")

- The worker runs on its own threads with no shared locks on the request path,
  except the peer-store write lock, which it holds only for the atomic
  directory swap.
- A credential source that hangs is cut at the base design's 3 s deadline.
- Each attestation source that fails is backed off on its own, capped at
  10 minutes, with jitter. A failing source never stops the others.
- Leaf allowlist rollout: an allowlist miss on a leaf issued before the epoch
  is accepted until expiry, as in the base design. A miss on any other leaf is
  refused and logged with the leaf's hash and the record it would have needed,
  so a mistake is diagnosable in one step.

### Battery and sleep

A second WireGuard stack (the userspace daemon) is a running cost on the
phone. It follows Lee's sleep-friendly o-node plan: discovery runs in wake
windows, and the worker's interval backs off while the screen is off. This
design does not build the wake timers. It only keeps the worker from holding a
wake lock of its own.

### One-time setup per device

- Linux and macOS: none beyond the installed Tailscale.
- Phone, and any Termux node: log the Termux daemon in once, after the
  Phase 0 loopback audit. The builder starts
  `tailscale --socket=... up --hostname=pixel-10-pro-ostadix` and hands Lee
  the login URL; that click is the only human step. After that, the Termux:Boot
  script brings it up on every boot as it already does.

## Phases (build order)

0. **Spike: userspace `whois`.** After the phone's Termux daemon is logged in,
   confirm from the phone that `whois` answers by address alone (companion)
   and by `address:port` for a connection forwarded from the daemon's netstack
   (userspace). If either fails, stop and come back to Lee with the evidence
   before building that backend.
1. Leaf allowlist and epoch (base design "Prerequisite"), with the passcode
   sidecar. Verified against the host's five existing records.
2. `olink-drmn` crate: attestation sources (native, userspace, companion),
   policy, frames, transcript, protocol `ostadix.tailnet-pairing/v1`, worker,
   listener on 7341, `o node autopair` commands.
3. Renewal, known peers, identity changes, suspension, `forget`, `block`.
4. `ssh-key` credential and SSH transport (with ports), then `owner-keys`.
5. `ticket` credential.
6. Docs: the ZERO_CONFIG_LAN.md statements listed in the base design.

Each phase ends with its part of the base design's "Acceptance" passing, plus
the anti-goal check: the host's existing pairs and a project mesh run still
work.

## Where it gets built and tested

- Source: `~/OSTADIX` on the phone, branch `autopair-universal`. aarch64 build
  with `ostadix-device build`. The x86_64 host builds the same branch for its
  side. Two-node acceptance runs between the phone and debianmacmini, then
  across the other paired machines.
- Commits: author `lostadi`, no co-author trailer (Lee's standing rule). Pushed
  to `lostadi/OSTADIX` as a branch, never to `master`, at the end of each
  phase.

## Decisions after the builder review (2026-12-21)

All of these are the designer's calls, made under Lee's delegation, except
where marked.

1. **Several stable IDs per node, in one exchange.** Each side's hello carries
   the list of every tailnet stable node ID its node holds (for the phone, the
   app's and the Termux daemon's), inside the signed transcript. The
   receiver binds each listed ID that it can attest through any of its
   sources, at pairing time or later in the sweep. `old-node-listed` still
   applies to a stable ID that the presenting node did **not** list. That
   keeps the protection against copied node state. v1 is not shipped, so
   this is the v1 wire format.
2. **Mixed versions.** Machines on older binaries keep their passcode pairs.
   Port 7341 being silent counts as "peer not upgraded": logged once per peer
   per day, never retried faster than the discovery interval, and never an
   error. `ticket` renewal runs only when both sides advertise it. Any
   Android or Termux node (a51 may be one) uses the same setup as the phone:
   "Phone" in the setup section means "any Termux node".
3. **Acceptance pair without touching real pairs.** Acceptance runs against a
   second, throwaway `o-node` instance on the phone with its own state root
   and ports. Its node ID is new, so it auto-pairs from scratch with
   debianmacmini. No existing passcode record is forgotten. The test instance
   and its records are removed after each run.
4. **`ssh-key` on Termux nodes: they sign but do not accept.** Termux host keys
   are owned by the same user as `o-node`, so matching a host key proves
   nothing there. Termux nodes produce `ssh-key` proofs and run
   `serve-stdio`, but never admit a peer by `ssh-key`. A root-backed variant
   using SukiSU is a possible later addition, not in this project.
   Termux nodes are fully covered by `tailnet`, so no capability is lost.
5. **SOCKS5 carries pairing and the 7341 listener only.** Service traffic
   (`octl`, placement, project mesh) keeps its current dial path. Because the
   phone's record binds both stable IDs (decision 1), service traffic is
   admitted whichever interface it leaves by. The `ostadix-api` connect paths
   are not touched.
6. **Loopback exposure.** In userspace mode, tailscaled forwards inbound
   tailnet connections to the phone's loopback services. Phase 0 lists every
   listening socket on the phone as root. If any service gives
   unauthenticated code execution, the login stops and the finding goes to
   Lee before the daemon joins the tailnet.
7. **No stopping to ask which node.** The base design's rule that a command
   without `--node` stops and lists the candidates is dropped. With no saved
   preference, the command picks the reachable active peer with the lowest
   recent round-trip time, prints which one it picked and why, and goes on.
   Ties break by node ID. This follows "nothing may stop execution". The
   lines in ZERO_CONFIG_LAN.md stay true.
8. **Companion owner check.** At setup, the companion's own logged-in user ID
   is pinned in `autopair.toml` (`companion_user_id`). A peer then confirms
   that it attests the app's address to the same user ID. Without both, the
   companion backend stays off.
9. **Tailscale key expiry (Lee's to decide).** By default the new
   `pixel-10-pro-ostadix` node must log in again when its key expires, which
   breaks "no human step after setup". Lee can turn key expiry off for that
   node in the admin console. Until then, the worker warns 14 days before
   expiry, and expiry never blocks anything else: the app route keeps working.

## Left to the builder

Internal module layout of `olink-drmn`; the SOCKS5 port; backoff constants
below the stated caps; the base design's own open questions that are not
settled above (pre-epoch leaf matching by subject, default for
`require_tailnet_lock`, the capability name). The builder decides these and
lists each decision in the phase's commit message.

## Parked

Making the phone's speakers louder (findings: the media curve already reaches
0 dB at max, the speakers use two cs35l43 amplifiers behind Google's audio
DSP, and speaker protection may cap loudness). That is the next project after
this one.
