# Auto-pairing, tailnet core (Phases 0–2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Machines owned by the same tailnet user that run `o-node` pair with each other in the background, with no passcode. The phone takes part through its Termux tailscaled, in two modes: userspace and companion.

**Architecture:**
- `ostadix-api` gains a leaf allowlist, enforced in the mTLS client verifier. It also gains a `trust.json` sidecar written into every staged peer directory, and public, generic pairing frame I/O.
- A new crate, `crates/olink-drmn`, holds attestation sources, policy, the `ostadix.tailnet-pairing/v1` protocol, the worker and the listener.
- `o-node` runs the worker inside `serve` behind cargo feature `olink-drmn`, handles `SIGHUP` and `SIGUSR1`, and exposes `o node autopair`.

**Tech Stack:** Rust 1.93.1 (edition 2021), rustls 0.23 (ring), serde_json, toml 1.1, ed25519-dalek 3, signal-hook 0.4, the openssl CLI (existing cert issuance), new `x509-parser` 0.18 (notBefore check), and the Tailscale CLI with `--json`.

**Spec:** `docs/superpowers/specs/2026-12-21-autopair-universal-design.md` (addendum, wins on conflict) and `TAILNET_AUTOPAIR.md` (base). Executors read both.

**Out of this plan (later plans):** Phase 3 (renewal, the sweep, identity changes, suspension, `forget` and `block` beyond the record delete), Phase 4 (`ssh-key`, `owner-keys`, SSH transport, `serve-stdio`), Phase 5 (`ticket`), Phase 6 (ZERO_CONFIG_LAN.md rewrite).
- `revoke-credential` and `serve-stdio` are registered as subcommands. They print `not built yet (phase 4/5)` and exit 2.

## Global Constraints

- Commits: `git -c user.name=lostadi -c user.email=ostadi.lee@gmail.com commit`. **No `Co-Authored-By` trailer, no Claude attribution anywhere.**
- Branch `autopair-universal`. Push the branch (never `master`) only at the end of Tasks 4 and 13.
- Ports: node 7337, bootstrap 7338, discovery 7339, passcode 7340, `DEFAULT_TAILNET_PAIRING_PORT = 7341`. The listener never binds a wildcard address.
- Frames: 4-byte big-endian length, then JSON of at most `MAX_LAN_PAIRING_FRAME_BYTES` (512 KiB), tagged `message` in kebab-case. Each read times out after 10 s. The whole exchange has a 60 s deadline.
- Schema `ostadix.tailnet-pairing/v1`. Suite `tailnet-whois+sha256+ed25519`.
- Signature labels:
  - responder: `OSTADIX/TAILNET-PAIRING/RESPONDER/V1\0`
  - initiator: `OSTADIX/TAILNET-PAIRING/INITIATOR/V1\0`
- Sidecar schema `ostadix.lan-peer-trust/v1`. Abort reasons exactly: `busy`, `policy`, `attestation`, `stable-id-mismatch`, `own-identity`, `conflict`, `old-node-listed`, `known-passcode`, `bad-bundle`, `bad-signature`, `bad-certificate`, `timeout`.
- Timing:
  - discovery interval 30 s; tailscaled probe every 30 s;
  - "who starts" grace 60 s;
  - backoff exponential with jitter, cap 10 min (per peer and per attestation source);
  - credential deadline 3 s;
  - key-expiry warning 14 days before expiry.
- Policy file: `$XDG_CONFIG_HOME/ostadix/autopair.toml`, else `~/.config/ostadix/autopair.toml`. This plan reads `enabled`, `allow_tags`, `allow_user_ids`, `trust_capability`, `require_tailnet_lock`, `blocked_nodes` and the new `companion_user_id`, plus `[sources]` (Task 6). It ignores unknown keys, so the later plans' keys don't break it.
- State: `$XDG_STATE_HOME/ostadix/autopair/{events.jsonl,status.json}`, else `~/.local/state/ostadix/autopair/`.
- **Anti-goal gate (every code task):** nothing in this plan may make `o-node serve` refuse a connection it accepts today, except leaves issued after the epoch that no active record holds. The worker never holds the peer-store lock outside the atomic directory swap. Worker errors are logged and backed off, never propagated into `serve`.

## Review Focus

1. **Existing passcode pairs across the upgrade.** The host's five records and the phone's record for `ostadix-debianmacmini-2a43db8a` were issued before the epoch. Both nodes must still accept them after upgrading. Test in Task 3 (`pre_epoch_leaf_admitted_until_expiry`) and on devices in Task 4.
2. **Rollback to an older binary, then forward again.** The epoch file and `trust.json` must not break an old reader, and the pid file must stay at two lines. Tests in Task 2 (`older_reader_ignores_sidecar`) and Task 11 (`pid_file_unchanged_signals_file_separate`).
3. **tailscaled stopped, logged out, or slow mid-run.** The worker keeps serving, status says `unavailable`, and recovery needs no restart. Test in Task 10 (`source_down_then_up_resumes_without_restart`).
4. **The phone's two tailnet IDs with one node ID.** This must never be treated as a conflict or `old-node-listed` when both IDs are listed in the signed hello. An unlisted ID must still trigger `old-node-listed`. Test in Task 8 (`listed_second_stable_id_binds`, `unlisted_stable_id_old_node_listed`).
5. **Many peers that don't run Ostadix** (11 tailnet machines, maybe 6 running o-node). Each silent peer costs at most one dial every 10 min, with no log flood. Test in Task 10 (`silent_peer_dialed_once_per_cap`).

---

## Phase 0: device spike (no product code)

### Task 0: Loopback audit, Termux daemon login, whois proofs

**Files:**
- Modify: `$PREFIX/var/service/tailscaled/run` (on the phone; back it up as `run.before-socks5`)
- Create: `docs/superpowers/evidence/2026-12-21-phase0.md` (recorded evidence; no secrets, no auth URLs)
- Create: `crates/olink-drmn/tests/fixtures/whois-native.json`, `status-native.json`, `whois-userspace.json`, `whois-companion.json`, `status-userspace.json` (the captured `--json` outputs, with IPs and IDs kept, since they're the owner's own; drop any `Capabilities` secrets, if present)

- [ ] **Step 1: Audit listening sockets on the phone as root.** Run `su -c 'cat /proc/net/tcp /proc/net/tcp6'`, map each inode to its process through `/proc/*/fd`, and list every LISTEN socket on 127.0.0.1, ::1, or 0.0.0.0/:: with its owning process. Record the list in the evidence file.
- [ ] **Step 2: Gate.** If any listener is a service that runs code or shell commands without authentication (an `adb`-style shell, a debugger, an unauthenticated REPL or HTTP exec), **stop**. Report it to Lee with the evidence, and do not log the daemon in. sshd on 8022 with key auth and o-node's mTLS 7337 pass.
- [ ] **Step 3: Add the proxy flag.** Insert `--socks5-server=localhost:1055` into the `tailscaled` exec line in the run script. Restart the daemon with `sv restart $PREFIX/var/service/tailscaled`. Expected: `sv status` shows `run:`.
- [ ] **Step 4: Log in.** Run `tailscale --socket=$PREFIX/var/run/tailscaled.sock up --hostname=pixel-10-pro-ostadix` in the background and capture the login URL. Hand Lee the URL; this is the only human step. Then poll `tailscale --socket=… status --json` until `BackendState` is `Running`.
- [ ] **Step 5: Prove companion whois.** On the phone, run `tailscale --socket=… whois --json 100.110.106.67` (debianmacmini). Expected: `Node.StableID` and `UserProfile.ID` 2951375797450503. Also run `whois --json 100.112.11.91` (the app's address). Expected: same user ID and the app node's stable ID `nPCX5oro8C21CNTRL`. Save both as fixtures.
- [ ] **Step 6: Prove userspace inbound and whois by `ip:port`.**
  - On the phone, run `nc -l 127.0.0.1 7341 & ` with a small wrapper that prints the peer `ip:port`. Use `socat -d -d TCP-LISTEN:7341,bind=127.0.0.1 -`, or a 10-line Python listener.
  - From the host, via `o_execute` with a bash block, run `nc -z -w5 <pixel-10-pro-ostadix IP> 7341`.
  - On the phone, run `tailscale --socket=… whois --json 127.0.0.1:<observed port>`.
  - Expected: debianmacmini's node and user. Save as `whois-userspace.json`.
  - If the connection does not arrive on 127.0.0.1, or `whois` fails, record it. **Userspace mode is then dropped from Task 6** (companion-only on the phone), and the evidence file says so.
- [ ] **Step 7: Prove SOCKS5 outbound.** On the phone, run `curl --socks5-hostname localhost:1055 -m5 telnet://100.110.106.67:7337 -v`. Expected: TCP connect succeeds.
- [ ] **Step 8: Capture native fixtures.** On the host, via `o_execute`, capture `tailscale whois --json <phone app IP>` and `tailscale status --json` (keep `Self` and two `Peer` entries only) as `whois-native.json` and `status-native.json`.
- [ ] **Step 9: Commit** the evidence and fixtures. The run-script edit is device state, not repo; record the change in the evidence file.

```bash
git add -- docs/superpowers/evidence/2026-12-21-phase0.md crates/olink-drmn/tests/fixtures
git -c user.name=lostadi -c user.email=ostadi.lee@gmail.com commit -m "Record phase 0 tailnet attestation evidence and fixtures"
```

---

## Phase 1: leaf allowlist

### Task 1: Trust sidecar type and staged write

**Files:**
- Create: `crates/ostadix-api/src/hosted_remote/trust.rs`
- Modify: `crates/ostadix-api/src/hosted_remote/lan.rs` (`write_paired_peer_directory`, `write_paired_lan_peer`, new public wrappers), `crates/ostadix-api/src/hosted_remote/mod.rs` (re-exports)
- Test: in-module `#[cfg(test)] mod tests` of `trust.rs` and `lan.rs`

**Interfaces:**
- Produces:
  - `pub const PEER_TRUST_SCHEMA_V1: &str = "ostadix.lan-peer-trust/v1";`
  - `pub struct PeerTrustV1`: fields exactly as in the base design's "The peer record" JSON, with these changes:
    - `tailnet_stable_node_ids: Vec<String>` replaces the singular field (addendum decision 1);
    - add `via: Option<TrustVia>`, where `TrustVia` is `Native | Userspace | Companion`;
    - `state: TrustState` (`Active | Suspended | Unattested`);
    - `trust_source: TrustSource` (`Passcode | Tailnet | SshKey | OwnerKeys`);
    - `credentials: Vec<CredentialEntry>`;
    - `issued_leaf_sha256: Vec<String>`;
    - `committed_at` and `attested_at`: RFC 3339 `String`.
  - The struct uses `#[serde(deny_unknown_fields)]`, rename_all kebab for enum values, snake for fields.
  - `pub fn read_peer_trust(paths: &StoredLanPeerPathsV1) -> Result<Option<PeerTrustV1>>`. `None` when `trust.json` is absent.
  - `StoredLanPeerPathsV1` gains `pub trust: PathBuf` (= `directory.join("trust.json")`).
  - `pub fn store_paired_lan_peer_with_trust(…same args as store_paired_lan_peer…, trust: &PeerTrustV1) -> Result<(StoredLanPeerV1, StoredLanPeerPathsV1)>` and `pub fn replace_paired_lan_peer_with_trust(…, trust: &PeerTrustV1)`. The existing two functions keep their signatures and write no sidecar.
  - `pub fn write_peer_trust(paths: &StoredLanPeerPathsV1, trust: &PeerTrustV1) -> Result<()>`, an atomic in-place rewrite for state changes that keep the record (used by Task 10 and Phase 3).

- [ ] **Step 1: Write failing tests.**
  - `sidecar_round_trips`: serialize a `PeerTrustV1` with two stable IDs, `via = Companion`, then read it back equal.
  - `sidecar_written_in_staged_directory`: `store_paired_lan_peer_with_trust` into a tempdir creates `trust.json` next to `peer.json`.
  - `replace_keeps_sidecar`: `replace_paired_lan_peer_with_trust` swaps both files together.
  - `older_reader_ignores_sidecar`: after a sidecar is written, `list_stored_lan_peers` and `load_stored_lan_peer` return the record unchanged.
  - `absent_sidecar_reads_none`.
- [ ] **Step 2: Run** `cargo test -p ostadix-api hosted_remote::trust hosted_remote::lan`. Expected: compile FAIL (types missing).
- [ ] **Step 3: Implement.** Thread `trust: Option<&PeerTrustV1>` through `write_paired_lan_peer` into `write_paired_peer_directory`. Write `trust.json` with `write_atomic(…, false)` **before** `peer.json`, so `peer.json` stays last, as today.
- [ ] **Step 4: Run the tests.** Expected: PASS, and the existing `lan.rs` tests still PASS.
- [ ] **Step 5: Commit** `Add the trust.json peer sidecar written with staged records`.

### Task 2: Allowlist epoch and leaf allowlist

**Files:**
- Create: `crates/ostadix-api/src/hosted_remote/allowlist.rs`
- Modify: `crates/ostadix-api/Cargo.toml` (add `x509-parser = "0.18"`), `src/bin/o-node.rs` (`ensure_lan_open_material_with_pki_key_algorithm` creates or checks the epoch; `LanOpenNodeMaterial` gains `allowlist_epoch: PathBuf`)
- Test: in-module tests

**Interfaces:**
- Produces:
  - `pub const ALLOWLIST_EPOCH_FILE: &str = "allowlist-epoch";`. It lives in the PKI dir beside the pairing CA and holds one RFC 3339 UTC timestamp line.
  - `pub fn ensure_allowlist_epoch(pki_dir: &Path, peers_root: &Path) -> Result<SystemTime>`:
    - creates the file if absent and no `peers/*/trust.json` exists;
    - **errors** if absent while any `trust.json` exists (base design rule);
    - returns the stored time if present.
  - `pub struct LeafAllowlist { epoch: SystemTime, leaves: HashSet<String>, lan_open_leaf: Option<String> }`.
  - `pub fn LeafAllowlist::load(peers_root: &Path, epoch: SystemTime, lan_open_leaf_sha256: Option<String>) -> Result<Self>`. It collects `issued_leaf_sha256` from every sidecar whose `state == Active`.
  - `pub enum LeafDecision { Listed, LanOpen, PreEpoch, Refused { leaf_sha256: String, not_before: Option<SystemTime> } }`.
  - `pub fn LeafAllowlist::decide(&self, leaf_der: &[u8], now: SystemTime) -> LeafDecision`.

- [ ] **Step 1: Write failing tests.**
  - `epoch_created_when_no_sidecars`.
  - `epoch_missing_with_sidecar_is_error`: the error message contains `allowlist epoch`.
  - `listed_leaf_admitted`.
  - `lan_open_leaf_only_when_configured`.
  - `pre_epoch_leaf_admitted_until_expiry`: generate a leaf with `openssl req -x509 -days 2` before the epoch and assert `PreEpoch`. A leaf with notAfter in the past gives `Refused`.
  - `post_epoch_unlisted_leaf_refused`.
  - `suspended_record_leaf_refused`: a sidecar with `state: suspended` gives `Refused`.
  - Generate test certs with the `openssl` CLI into a tempdir, as `o-node` tests already do. Skip the test with a printed reason when `openssl` is absent.
- [ ] **Step 2: Run** `cargo test -p ostadix-api hosted_remote::allowlist`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `x509_parser::parse_x509_certificate` for `validity.not_before` and `not_after`. The pre-epoch rule is `not_before < epoch && now < not_after`. In `o-node`, call `ensure_allowlist_epoch` from `ensure_lan_open_material_with_pki_key_algorithm` after the PKI exists, so both `start` and `pair` create it.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** `Add the allowlist epoch and leaf allowlist decisions`.

### Task 3: Enforce the allowlist in the mTLS server verifier; passcode pairing writes sidecars

**Files:**
- Modify: `crates/ostadix-api/src/hosted_remote/tls.rs` (`ServerTlsIdentity` gains `pub allowlist: Option<Arc<RwLock<LeafAllowlist>>>`; `build_server_config_for_alpns` wraps the verifier), `src/bin/o-node.rs` (`serve` loads the allowlist when running with automatic material and reloads it on `SIGHUP` (Task 11) and after every commit; `verify_and_store_pairing` writes a sidecar with `trust_source = Passcode`, `credentials = [{type: passcode}]`, and the SHA-256 of the DER of the leaf `sign_pairing_client_csr` issued)
- Test: `tls.rs` in-module tests; `tests/hosted_remote_cli.rs` (existing passcode pairing test extended)

**Interfaces:**
- Consumes: `LeafAllowlist::decide` (Task 2), `PeerTrustV1` (Task 1).
- Produces: `struct AllowlistClientVerifier { inner: Arc<dyn ClientCertVerifier>, allowlist: Arc<RwLock<LeafAllowlist>> }`, which implements `rustls::server::danger::ClientCertVerifier`:
  - it delegates everything to `inner`, then calls `decide` on the end-entity;
  - `Refused` returns `Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)`, and an `eprintln!` line `o-node: refused client leaf <sha256>: not issued to an active peer (issued <notBefore>)`.
  - `sign_pairing_client_csr` returns the PEM unchanged. The hash is computed in `verify_and_store_pairing` from that PEM.

- [ ] **Step 1: Write failing tests.**
  - `allowlist_verifier_refuses_unlisted_post_epoch_leaf`: an in-process rustls handshake with a test CA and two client leaves, where only the listed one connects.
  - `allowlist_none_keeps_today_behavior`: with `allowlist: None`, every leaf chaining to the CA connects.
  - Extend the passcode pairing CLI test to assert that `trust.json` exists on both sides after `o node pair`, with `trust_source = "passcode"` and one `issued_leaf_sha256`.
- [ ] **Step 2: Run** `cargo test -p ostadix-api hosted_remote::tls` and `cargo test --test hosted_remote_cli pair`. Expected: FAIL.
- [ ] **Step 3: Implement** as specified. The allowlist applies only on the `serve` path with automatic LAN material. Explicit `--client-ca` operator configurations get `allowlist: None`, which is today's behavior.
- [ ] **Step 4: Run the tests and the full crate suite** (`cargo test -p ostadix-api`). Expected: PASS with no regressions.
- [ ] **Step 5: Commit** `Enforce the leaf allowlist on automatic nodes and record passcode leaves`.

### Task 4: Phase 1 device acceptance

- [ ] **Step 1: Build on the phone.** `ostadix-device build` (release). Expected: `target/release/o-node` exists.
- [ ] **Step 2: Build on the host.** Push branch `autopair-universal`. Then, via `o_execute` with a bash block on the host, run `git fetch`, then `git worktree add ~/ostadix-autopair autopair-universal`, then `cargo build --release --bin o-node --bin octl`. Expected: exit 0.
- [ ] **Step 3: Install and restart.**
  - Phone: copy into `~/.local/bin/` (the old binary becomes `o-node.before-autopair`), then `sv restart o-node`.
  - Host: use the host's installer path for `o-node serve`. Inspect how the running `o-node serve` (pid seen at `state/current/target/release/o-node`) is supervised before replacing it, and keep the old binary.
- [ ] **Step 4: Anti-goal check.**
  - From the phone, `octl node profile --node ostadix-debianmacmini-2a43db8a` succeeds.
  - From the host, `octl node profile --node ostadix-localhost-c1ab0519` succeeds, and so does the same for each of the host's other four records that is online.
  - One `o node run --node <peer> examples/hello.O` prints `2`.
  - Logs show no `refused client leaf` line for these peers.
- [ ] **Step 5: Rollback check on the phone.** Restore `o-node.before-autopair`, run `o node status` and `octl node profile` (both work), then reinstall the new binary.
- [ ] **Step 6: Record** the results in `docs/superpowers/evidence/2026-12-21-phase1.md`, commit, and push the branch.

---

## Phase 2: `olink-drmn` tailnet core

### Task 5: Crate scaffold and shared primitives made public

**Files:**
- Create: `crates/olink-drmn/Cargo.toml` (deps: `ostadix-api` path, `anyhow`, `serde`, `serde_json`, `toml`, `sha2`, `hex`, `ed25519-dalek`, `getrandom`, `socket2`), `crates/olink-drmn/src/lib.rs`
- Modify: root `Cargo.toml`:
  - `members` += `"crates/olink-drmn"`;
  - `[features] olink-drmn = ["dep:olink-drmn"]`;
  - `olink-drmn = { path = "crates/olink-drmn", optional = true }`.
- Modify: `crates/ostadix-api/src/hosted_remote/pairing.rs`:
  - `pub fn write_frame_json<T: Serialize>(stream: &mut impl Write, frame: &T) -> Result<()>`;
  - `pub fn read_frame_json<T: DeserializeOwned>(stream: &mut impl Read) -> Result<T>`.
  The existing `write_frame` and `read_frame` become thin wrappers. Length and private-material checks are unchanged.
- Modify: `crates/ostadix-api/src/canonical_cbor.rs`: `signing_preimage` becomes `pub`, re-exported as `ostadix_api::signing_preimage`.

- [ ] **Step 1: Write failing tests** in `pairing.rs`:
  - `generic_frame_round_trip_over_cursor`;
  - `generic_frame_rejects_private_key_marker`;
  - `generic_frame_rejects_oversize`.
- [ ] **Step 2: Run** `cargo test -p ostadix-api hosted_remote::pairing`. Expected: FAIL.
- [ ] **Step 3: Implement**, and create the empty crate with `pub const DEFAULT_TAILNET_PAIRING_PORT: u16 = 7341;`.
- [ ] **Step 4: Run** the tests, then `cargo build -p olink-drmn` and `cargo build --features olink-drmn --bin o-node`. Expected: PASS and exit 0.
- [ ] **Step 5: Commit** `Scaffold olink-drmn and expose generic pairing frames`.

### Task 6: Attestation sources (native, userspace, companion)

**Files:**
- Create: `crates/olink-drmn/src/attest.rs`, `crates/olink-drmn/src/attest/tailscale_cli.rs`
- Test: `crates/olink-drmn/tests/attest.rs` (uses the Task 0 fixtures)

**Interfaces:**
- Produces:
  - `pub struct Attestation { pub stable_node_id: String, pub node_key: String, pub addresses: Vec<IpAddr>, pub user_id: Option<u64>, pub login: Option<String>, pub tags: Vec<String>, pub sharer: bool, pub sharee: bool, pub capabilities: Vec<String>, pub node_name: String, pub key_expiry: Option<SystemTime> }`.
  - `pub enum SourceKind { Native, Userspace, Companion }`.
  - `pub enum WhoisError { Unavailable(String), NotFound, Timeout }`. `Unavailable` and `Timeout` mean refuse-not-suspend.
  - `pub trait AttestationSource: Send + Sync`:
    - `fn kind(&self) -> SourceKind;`
    - `fn whois(&self, remote: SocketAddr) -> Result<Attestation, WhoisError>;`
    - `fn self_node(&self) -> Result<Attestation, WhoisError>;`
    - `fn peers(&self) -> Result<Vec<Attestation>, WhoisError>;`
    - `fn tailnet_lock_enabled(&self) -> Result<bool, WhoisError>;`
    - `fn listen_addrs(&self) -> Vec<SocketAddr>;`
  - `listen_addrs` returns, by kind:
    - Native: own tailnet IPs on 7341.
    - Userspace: `127.0.0.1:7341`.
    - Companion: the primary client's addresses on 7341, which are the addresses `whois` returns for this device's other node and which exist on a local interface.
  - `pub struct TailscaleCli { pub socket: Option<PathBuf>, pub kind: SourceKind, pub timeout: Duration }`, which implements the trait by running `tailscale [--socket=S] whois --json <ip or ip:port>` and `status --json`:
    - Native and Companion pass the bare IP;
    - Userspace passes `ip:port`;
    - 3 s deadline (kill on timeout).
  - Parsing reads the field names observed in the fixtures. The `peers()` sharee flag comes from `status --json`.
  - `pub fn discover_sources(config: &SourcesConfig) -> Vec<Box<dyn AttestationSource>>`. `SourcesConfig` is the new `[sources]` table in `autopair.toml`:
    ```toml
    [sources]
    native = "auto"                 # "auto" | "off" | path to socket
    userspace_socket = ""           # e.g. Termux: $PREFIX/var/run/tailscaled.sock
    userspace_socks5 = ""           # e.g. "127.0.0.1:1055"
    companion = false               # true on devices whose primary client hides its API
    ```
  - Defaults by platform:
    - Termux (`$PREFIX` contains `com.termux`): `userspace_socket` = `$PREFIX/var/run/tailscaled.sock`, `userspace_socks5` = `127.0.0.1:1055`, `companion` = true, native off.
    - Elsewhere: native auto.
  - `pub fn dial(&self, target: SocketAddr, timeout: Duration) -> io::Result<TcpStream>` on `TailscaleCli`:
    - Userspace: SOCKS5 CONNECT (no auth, RFC 1928, about 40 lines; no new crate);
    - others: direct `TcpStream::connect_timeout`.

- [ ] **Step 1: Write failing tests.**
  - Parse each fixture into `Attestation`. Assert `user_id == Some(2951375797450503)` and the expected stable IDs.
  - `userspace_whois_passes_ip_port` and `native_whois_passes_bare_ip`: use a fake `tailscale` script on `PATH` that echoes its argv as JSON into a file.
  - `timeout_is_whois_timeout`: the fake script sleeps 5 s.
  - `socks5_connect_bytes`: a fake SOCKS5 server on localhost asserts the exact request bytes `05 01 00` / `05 01 00 01 <ip> <port>`.
  - `termux_defaults`.
- [ ] **Step 2: Run** `cargo test -p olink-drmn --test attest`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Add native, userspace and companion attestation sources`.

### Task 7: Policy

**Files:**
- Create: `crates/olink-drmn/src/policy.rs`
- Test: `crates/olink-drmn/tests/policy.rs`

**Interfaces:**
- Produces:
  - `pub struct AutopairConfig { pub enabled: bool, pub allow_tags: Vec<String>, pub allow_user_ids: Vec<u64>, pub trust_capability: bool, pub require_tailnet_lock: bool, pub blocked_nodes: Vec<String>, pub companion_user_id: Option<u64>, pub sources: SourcesConfig }`.
  - Defaults are those of the base design's "Options". Unknown keys are ignored, using `#[serde(default)]` without `deny_unknown_fields`.
  - `pub fn load_config(path: &Path) -> Result<AutopairConfig>`. An absent file gives the defaults.
  - `pub fn config_path() -> PathBuf`.
  - `pub enum PolicyDecision { Trusted, Refused(RefusalReason) }`.
  - `pub enum RefusalReason { NotOwnAddress, NotAttested, DifferentOwner, Tagged, LocalTagged, Shared, Sharee, Blocked, CapabilityOff, TailnetLockRequired, CompanionOwnerMismatch }`, each with a `fmt::Display` phrase that status prints.
  - `pub fn evaluate(local: &Attestation, peer: &Attestation, remote: IpAddr, cfg: &AutopairConfig, lock_enabled: bool) -> PolicyDecision`. This implements the base design's `trusted(peer)` formula exactly, with rule 1 meaning `peer.addresses.contains(&remote)`, plus the cheap range pre-filter.
  - `pub fn companion_ready(cfg: &AutopairConfig, companion_self: &Attestation, primary_via_companion: &Attestation) -> bool`. True only when `cfg.companion_user_id == Some(companion_self.user_id)` and `primary_via_companion.user_id` equals it (addendum decision 8).

- [ ] **Step 1: Write failing tests**, one per base-design negative control that policy owns:
  - `different_owner_same_login_refused`;
  - `shared_in_refused`;
  - `sharee_refused`;
  - `tagged_peer_not_allowed_refused`;
  - `local_tagged_trusts_none`;
  - `capability_off_refused`;
  - `capability_one_way` (the capability held only by the peer toward us is accepted for that direction only);
  - `service_address_refused` (100.100.100.100, `fd7a:115c:a1e0::53`);
  - `via4via6_refused` (`fd7a:115c:a1e0:b1a::1`);
  - `lan_address_refused`;
  - `blocked_stable_id_refused`;
  - `same_owner_untagged_trusted`;
  - `companion_ready_requires_pinned_and_matching_user`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Add auto-pairing policy and configuration`.

### Task 8: Protocol `ostadix.tailnet-pairing/v1`

**Files:**
- Create: `crates/olink-drmn/src/protocol.rs`
- Test: `crates/olink-drmn/tests/protocol.rs`

**Interfaces:**
- Consumes: `read_frame_json` and `write_frame_json` (Task 5), `signing_preimage` (Task 5), `PairingPublicIdentityV1`, `PairingLocalIdentityV1`, `Attestation` (Task 6), `AbortReason`.
- Produces:
  - `pub enum TailnetFrameV1`, serde tag `message`, kebab-case: `ServerHello`, `ClientHello`, `ServerBundle`, `ClientFinish`, `ServerFinish`, `Abort { reason: AbortReason }`, with the base design's fields, changed as follows:
    - `responder_tailnet_nodes: Vec<String>` and `initiator_tailnet_nodes: Vec<String>` (all of the sender's own stable IDs, primary first) replace the singular sender-side fields;
    - the receiver-observed fields stay singular: `initiator_tailnet_node` in `server-hello` is what the responder's `whois` returned, and `responder_tailnet_node` in `client-hello` is what the initiator's `whois` returned;
    - `credential_proofs` is omitted in this plan (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`, kept as an opaque `Vec<serde_json::Value>` for Phase 4).
  - `pub enum AbortReason`: the 12 codes, kebab-case.
  - `pub struct OwnHello { pub bundle_node_id: String, pub receipt_public_key: String, pub credentials: Vec<String> }`. It is this node's hello data; `credentials` is `["tailnet"]` in this plan. The bundle itself comes from `hooks.local_identity_for_peer`.
  - `pub struct TranscriptV1<'a>`: field order `schema, suite, mode, responder_nonce, initiator_nonce, initiator_tailnet_nodes, responder_tailnet_nodes, initiator_observed, responder_observed, initiator_bundle, responder_bundle`. `exchange_id = hex(sha256(serde_json::to_vec(&transcript)))`.
  - Signing: Ed25519 over `signing_preimage(LABEL, sha256(transcript))`, with the receipt key from `node-signing-key` (the V2 journal key). The caller passes `sign: &dyn Fn(&[u8]) -> Result<[u8;64]>`.
  - `pub struct Hooks<'a>` holds the callbacks the caller supplies:
    - `local_identity_for_peer: Box<dyn FnOnce(&PairingPublicIdentityV1) -> Result<PairingLocalIdentityV1> + 'a>`;
    - `sign_peer_csr: Box<dyn FnOnce(&PairingPublicIdentityV1) -> Result<String> + 'a>`;
    - `sign_transcript: Box<dyn Fn(&[u8]) -> Result<[u8; 64]> + 'a>`;
    - `record_check: Box<dyn Fn(&PeerView) -> RecordCheck + 'a>`;
    - `admit: Box<dyn Fn(&PeerView) -> Result<Admission, AbortReason> + 'a>`.
  - `pub struct PeerView { pub bundle: PairingPublicIdentityV1, pub listed_stable_ids: Vec<String>, pub observed: Attestation }`.
  - `pub enum RecordCheck { New, SamePinsActive, KnownPasscode, Conflict, OldNodeListed }`.
  - `pub struct Admission { pub bind_stable_ids: Vec<String> }`. These are the listed IDs that the local sources attested to the same user (decision 1).
  - `pub struct Committed { pub peer: PairingPublicIdentityV1, pub local_issued_client_cert_pem: String, pub issued_to_peer_cert_pem: String, pub exchange_id: String, pub bound_stable_ids: Vec<String>, local_private_client_key_pem: Zeroizing<Vec<u8>> }`.
  - `pub fn respond(stream: impl Read + Write, observed: Attestation, own_ids: Vec<String>, own: &OwnHello, hooks: Hooks, deadline: Instant) -> Result<Committed, ProtocolError>`.
  - `pub fn initiate(stream: impl Read + Write, observed: Attestation, own_ids: Vec<String>, own: &OwnHello, hooks: Hooks, deadline: Instant) -> Result<Committed, ProtocolError>`.
  - `ProtocolError { reason: AbortReason, detail: String }`. On any error before commit, the function sends `abort` if the stream is still writable.
  - Commit ordering is exactly the base design's "Commit rules". The responder's commit runs inside `respond` through `hooks.admit`'s caller, before `server-finish`. Expose `commit: Box<dyn FnOnce(&Committed) -> Result<()>>` as one more hook, so the store write happens there.
- Old-node rule (decision 1): `record_check` returns `OldNodeListed` only when a record exists for the same node ID with equal pins and the presenting stable ID is **not** in `listed_stable_ids` while the record's bound ID is still online. `SamePinsActive` with a newly listed ID adds that ID to the binding.

- [ ] **Step 1: Write failing tests**, run over `std::os::unix::net::UnixStream::pair()` with fake hooks and a test CA via `openssl`:
  - `pair_happy_path_same_exchange_id`;
  - `listed_second_stable_id_binds`;
  - `unlisted_stable_id_old_node_listed`;
  - `replayed_server_hello_new_connection_bad_signature`;
  - `reflected_signature_bad_signature`;
  - `own_bundle_reflected_own_identity`;
  - `observed_mismatch_stable_id_mismatch`;
  - `known_passcode_aborts_without_issue` (assert `sign_peer_csr` was never called);
  - `conflict_aborts`;
  - `policy_refusal_no_certificate_issued`;
  - `deadline_60s_timeout` (inject a 50 ms deadline);
  - `abort_reason_wire_names` (all 12 strings).
- [ ] **Step 2: Run** `cargo test -p olink-drmn --test protocol`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Implement the tailnet pairing protocol with multi-ID binding`.

### Task 9: Store bridge (record checks and commit)

**Files:**
- Create: `crates/olink-drmn/src/store.rs`
- Test: `crates/olink-drmn/tests/store.rs`

**Interfaces:**
- Consumes: `store_paired_lan_peer_with_trust`, `replace_paired_lan_peer_with_trust`, `read_peer_trust`, `list_stored_lan_peers`, `load_stored_lan_peer`, `LeafAllowlist` reload (Tasks 1–3).
- Produces:
  - `pub fn record_check(peers_root: &Path, view: &PeerView, online_stable_ids: &HashSet<String>) -> RecordCheck`:
    - pins are node ID, server CA, server name, and receipt key;
    - a passcode sidecar, or no sidecar, with equal pins gives `KnownPasscode`.
  - `pub fn commit(peers_root: &Path, peer_addr: SocketAddr, c: &Committed, via: TrustVia, observed: &Attestation, check: RecordCheck) -> Result<()>`:
    - `New` calls `store_…_with_trust`;
    - `SamePinsActive` calls `replace_…_with_trust`, after re-confirming that the four pins are equal;
    - `trust_source = Tailnet`;
    - `issued_leaf_sha256 = [sha256(der(issued_to_peer_cert_pem))]`;
    - `tailnet_stable_node_ids = c.bound_stable_ids`;
    - after that, it appends a `committed` event (Task 10's `events::append`) and calls `reload_allowlist()` (a callback passed in by `o-node`).
- [ ] **Step 1: Write failing tests:**
  - `new_record_has_tailnet_sidecar`;
  - `passcode_same_pins_is_known_passcode`;
  - `passcode_different_pins_is_conflict`;
  - `same_pins_active_adds_listed_id`;
  - `commit_reloads_allowlist` (the callback was invoked).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Bridge tailnet pairing commits into the peer store`.

### Task 10: Worker, listener, locks, backoff, status

**Files:**
- Create: `crates/olink-drmn/src/worker.rs`, `crates/olink-drmn/src/listener.rs`, `crates/olink-drmn/src/events.rs`
- Test: `crates/olink-drmn/tests/worker.rs` (fake `AttestationSource`s and fake peers on localhost)

**Interfaces:**
- Consumes: Tasks 6–9.
- Produces:
  - `pub struct WorkerHandle { pub fn request_pass(&self); pub fn reload(&self, cfg: AutopairConfig); pub fn stop(self); }`.
  - `pub fn spawn_worker(ctx: WorkerContext) -> Result<WorkerHandle>`. It never returns `Err` for runtime conditions, only for thread spawn failure.
  - `pub struct WorkerContext { pub config: AutopairConfig, pub peers_root: PathBuf, pub state_dir: PathBuf, pub own: OwnHello, pub sources: Vec<Box<dyn AttestationSource>>, pub hooks_factory: Box<dyn Fn() -> Hooks<'static> + Send + Sync>, pub reload_allowlist: Box<dyn Fn() + Send + Sync>, pub clock: Box<dyn Fn() -> SystemTime + Send + Sync> }`.
  - `events::append(state_dir, Event)` writes JSONL with fields `ts, kind, peer_node_id?, stable_id?, reason?, detail?`.
  - The status writer produces `status.json`:
    ```json
    {"sources":[{"kind":"userspace","state":"reachable|unavailable","detail":"..."}],
     "policy":"default (same owner, untagged, not shared)","local_owner":2951375797450503,
     "key_expiry_warning":null,
     "peers":[{"name":"debianmacmini","stable_id":"...","node_id":"...","state":"active|no-listener|refused|known-passcode|conflict|backoff","reason":"...","next_try_secs":600}]}
    ```
- Behavior (base design "Background worker" and "Tailnet pairing listener", plus the addendum):
  - Each source is probed every 30 s while unavailable, with its own backoff, capped at 10 min with jitter. One failing source never blocks another.
  - Discovery is the union of `peers()` across sources, deduplicated by stable ID. The worker polls every 30 s; the notification stream is deferred to Phase 3.
  - "Who starts": the lower stable ID starts at once, the higher waits 60 s.
  - One lock per peer: a non-blocking `Mutex<HashSet>` keyed by stable ID, then node ID. The hand-over rule follows the base design.
  - Per-peer backoff is capped at 10 min and resets when the peer's entry changes.
  - `no listener` peers are retried at the cap.
  - Dialing goes through the source that discovered the peer: userspace uses SOCKS5, companion and native dial directly.
  - A listener runs per `listen_addrs()`, rebinding when addresses change. The gate is `whois` through the **listener's own source**, plus rules 1 and 2, plus `blocked_nodes`. A failing gate closes the connection with no response. Each remote is rate-limited to one connection per 5 s.
  - If `key_expiry` of the userspace or companion self node is within 14 days, `status.key_expiry_warning` is set and an event is logged once per day.
  - Every error is logged to events and backed off. The worker thread catches panics (`catch_unwind`) and restarts itself after the cap, so `serve` is never affected.
- [ ] **Step 1: Write failing tests:**
  - `two_workers_pair_within_90s` (fake clock, two in-process workers on localhost with fake sources attesting each other);
  - `simultaneous_initiation_one_exchange`;
  - `silent_peer_dialed_once_per_cap`;
  - `source_down_then_up_resumes_without_restart`;
  - `gate_closes_unattested_without_response`;
  - `blocked_stable_id_closed_at_gate`;
  - `passcode_offer_never_consumed` (port 7340 is never dialed);
  - `panic_in_exchange_does_not_kill_worker`;
  - `key_expiry_warning_within_14_days`.
- [ ] **Step 2: Run** `cargo test -p olink-drmn --test worker`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Add the auto-pair worker, listener and status reporting`.

### Task 11: `o-node` integration, signals and commands

**Files:**
- Modify: `src/bin/o-node.rs`:
  - `serve` spawns the worker when built with `olink-drmn` and `config.enabled`;
  - a signals file `<pidfile>.signals` holds `pid` and `launch_token` and is written at start;
  - `SIGHUP` reloads `autopair.toml` and the allowlist; `SIGUSR1` calls `request_pass`;
  - the `Autopair(AutopairArgs)` subcommand has `status|on|off|now|forget NODE_ID|block ID|unblock ID|revoke-credential TYPE|serve-stdio`.
- Modify: `src/bin/o-cli/native_dispatch.rs` (add `"autopair"` to the `o-node` list), `src/bin/o-cli.rs` (help line), `src/command_catalog.rs` (list `node autopair`).
- Test: `tests/hosted_remote_cli.rs`

**Interfaces:**
- Consumes: `spawn_worker`, `load_config`, `events`, the `status.json` format (Task 10).
- Command behavior:
  - `on`/`off` rewrite only the `enabled` key, preserving the rest of the file through `toml_edit` (add `toml_edit = "0.23"` to the root crate under the `olink-drmn` feature). Then send `SIGHUP` when the signals file matches the live pid file and the existing `o node stop` identity check passes. Otherwise print `applies after o node restart`.
  - `now` sends `SIGUSR1` under the same rule.
  - `status` prints the base design's text layout from `status.json`, plus the last 10 events.
  - `forget` deletes the peer directory under the store lock, reloads the allowlist through `SIGHUP`, and appends an event.
  - `block` and `unblock` edit `blocked_nodes`, and `block` also forgets, as in the base design.
  - `revoke-credential` and `serve-stdio` print `not built yet (phase 4/5)` and exit 2.
  - `o node list` (in `octl`) adds the columns trust source, state, tailnet name and stable IDs, read from each record's sidecar. A record without a sidecar shows `passcode (pre-epoch)`.
  - On the first `serve` that starts the worker while paired records already exist and no `autopair.toml` exists, print once: `o-node: auto-pairing is on; turn it off with: o node autopair off`. It is not printed again, because a marker `autopair-notice-shown` is kept in the state dir.
  - Without the feature, every `autopair` subcommand prints `auto-pairing is not built into this o-node (feature olink-drmn)` and exits 2.
- [ ] **Step 1: Write failing tests:**
  - `autopair_status_reads_status_json`;
  - `autopair_off_writes_enabled_false_keeps_other_keys`;
  - `pid_file_unchanged_signals_file_separate` (the pid file still has exactly two lines);
  - `now_without_matching_signals_file_prints_restart_message`;
  - `forget_removes_record_and_allowlist_entry`;
  - `o_cli_routes_autopair_to_o_node`;
  - `node_list_shows_trust_columns`;
  - `first_start_notice_printed_once`.
- [ ] **Step 2: Run** `cargo test --features olink-drmn --test hosted_remote_cli autopair`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests, then `cargo test --features olink-drmn` (full). Expected: PASS.
- [ ] **Step 5: Commit** `Run the auto-pair worker in o-node and add o node autopair`.

### Task 12: Resolver and per-connection rules for tailnet records

**Files:**
- Modify:
  - `crates/ostadix-api/src/hosted_remote/node.rs`: a `pub trait TailnetGate: Send + Sync { fn check(&self, remote: SocketAddr, record: &PeerTrustV1) -> GateResult; }` and `GateResult { Allow, Refuse, RefuseAndSuspend }`, consulted after mTLS when the presented leaf belongs to a record whose credentials are `tailnet` alone;
  - `src/bin/octl.rs` and `crates/ostadix-api/src/hosted_remote/project_mesh.rs`: skip records whose sidecar `state != active`;
  - `octl`'s `choose_stored_peer`: with no `--node` and no `_preferred`, pick the reachable active peer with the lowest round-trip time, measured by a TCP connect to `service_port` with a 1 s timeout per peer, in parallel. Ties break by node ID. Print `using <node_id> (lowest latency <ms> ms; pass --node to choose)` to stderr (addendum decision 7).
- Create: `crates/olink-drmn/src/gate.rs` implements `TailnetGate` with the worker's sources:
  - whois mismatch gives `RefuseAndSuspend`;
  - `WhoisError::Unavailable` or `Timeout` gives `Refuse`;
  - when the inbound connection comes through a userspace source, the gate resolves `127.0.0.1:port` through the userspace `whois`.
- Test: `node.rs` in-module tests, `tests/hosted_remote_cli.rs`
- [ ] **Step 1: Write failing tests:**
  - `tailnet_only_record_refused_from_lan_address`;
  - `tailnet_only_record_allowed_from_own_tailnet_address`;
  - `whois_unavailable_refuses_without_suspend`;
  - `suspended_record_skipped_by_resolver`;
  - `no_preference_picks_lowest_latency_and_says_so`;
  - `passcode_record_unaffected_by_gate`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Records with a `passcode` credential never consult the gate (anti-goal).
- [ ] **Step 4: Run** the tests, then the full suite. Expected: PASS.
- [ ] **Step 5: Commit** `Apply tailnet-only record rules and latency-based node choice`.

### Task 13: Two-node acceptance on devices

- [ ] **Step 1: Build and install** with `--features olink-drmn` on the phone and the host, as in Task 4.
- [ ] **Step 2: Start a throwaway instance on the phone** (addendum decision 3):
  - `XDG_CONFIG_HOME=~/.cache/autopair-test/config XDG_STATE_HOME=~/.cache/autopair-test/state o-node serve` with service port 7347 and pairing port 7351, using a test-only env override `O_AUTOPAIR_TEST_PORTS=7347,7351` read only when `O_AUTOPAIR_TEST=1`;
  - it uses the userspace source.
- [ ] **Step 3: Check the positive cases.**
  - Within 90 s, `o node list` on both sides shows the other with trust `tailnet` and the same `exchange_id`. On the phone this goes through `XDG_*` pointing at the test dirs.
  - Run `o node run --node <test node> examples/hello.O` from the host and expect `2`.
  - Restart the phone's main node with the feature, and confirm in `o node autopair status` on the phone that debianmacmini is `known-passcode`, with no new record.
- [ ] **Step 4: Check the negative cases on devices.**
  - Hand-edit `autopair.toml` on the test instance with `blocked_nodes = [<host stable id>]`, send `SIGHUP`, and run `forget`. The host is refused at the gate.
  - `sv stop tailscaled` on the phone. The status source shows `unavailable`, the main node's passcode pairs still work (`octl node profile`), and after `sv start` the source recovers without a restart.
- [ ] **Step 5: Run the anti-goal check from Task 4, step 4, again.**
- [ ] **Step 6: Clean up.** Stop the test instance, `rm -rf ~/.cache/autopair-test`, and forget the test node's record on the host.
- [ ] **Step 7: Record** results in `docs/superpowers/evidence/2026-12-21-phase2.md` (pass/fail per acceptance line, with command output excerpts). Commit and push the branch.
