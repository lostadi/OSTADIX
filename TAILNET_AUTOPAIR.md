# Tailnet auto-pairing (schematic)

Status: design proposal, not implemented. Written 2026-12-17 and revised the
same day after two rounds of independent review against the code at
`e6bfcc5`.
Builds on [docs/ZERO_CONFIG_LAN.md](docs/ZERO_CONFIG_LAN.md), which describes
passcode pairing, discovery, the resolver pipeline, and storage.

## Goal

Pairing should happen the way an address arrives from DHCP. A node starts and
pairs with its owner's other nodes in the background, with no passcode, no
command, and no transport coordinates typed by anyone. It keeps up as machines
join, leave, and get reinstalled.

## The idea

Passcode pairing proves one thing: the same person is at both machines,
carrying a ten-digit secret between them. On a Tailscale network (a tailnet)
that proof already exists in another form. WireGuard authenticates every packet
to a node key, and the tailnet's coordination server binds each node key to an
owner, which is either a user or a set of tags. tailscaled lets local processes
ask who is on the other end of a tailnet connection (`whois`).

Auto-pairing replaces the human-carried passcode with that attested identity
and a local policy check. It then runs a certificate exchange that produces the
same result passcode pairing produces today. Everything after pairing stays as
it is, including mutual TLS 1.3, the pinned identities, and the resolver
pipeline.

## What stays the same

- The ordinary-use rule in ZERO_CONFIG_LAN.md still holds. Transport
  coordinates, certificates, keys, and leases are internal protocol state,
  never ordinary user input.
- The pairing result does not change. Each side sends the public identity
  bundle passcode pairing already uses (`PairingPublicIdentityV1` in
  `pairing.rs`: node ID, server name, service port, V2 support, server CA,
  client-issuer CA, a CSR for a fresh per-peer client key, and receipt public
  key). Each destination issues the other a client certificate, and later
  traffic uses TLS 1.3 mutual X.509. The record pins the peer's node ID, server
  CA, server name, and receipt public key. These four are "the pins" below.
- Conflicting pins for a known node fail closed. The bounded exceptions are
  under "Identity changes".
- Passcode pairing remains the path for peers outside the tailnet, peers owned
  by someone else, and hosts where tailscaled is not reachable. The auto-pair
  worker never connects to the passcode port 7340, so it cannot consume a
  passcode offer.
- Pairing still does not authorize placement. The Hosted V2 authorizer boundary
  in ZERO_CONFIG_LAN.md is unchanged. That also means a paired peer can submit
  work that this node runs, so every trust rule below decides who can run code
  on the node.

## Prerequisite: a leaf allowlist

Today the server trusts the whole client-CA bundle. `o-node.rs` builds
`client-ca-bundle.pem` from the pairing CA and the legacy LAN-open CA
(`refresh_client_ca_bundle`), and the verifier in `tls.rs` accepts any leaf
that chains to either one. That includes the shared client key that older
`--lan-open` peers may still hold. Nothing a node does to one peer record can
stop that peer's certificate from working, so suspension and revocation would
only be advisory.

Auto-pairing therefore ships only together with a leaf allowlist. The server
keeps the existing chain check, then accepts the presented leaf only when its
SHA-256 (the value `peer_principal_sha256` in `tls.rs` already computes) is one
of these:

- the leaf this node issued to the peer of an active record, recorded when the
  record is committed (see "The peer record");
- the shared LAN-open client leaf, the one the LAN-open bootstrap hands out,
  only while the node runs with `--lan-open`;
- a pairing-CA leaf issued before the allowlist epoch, until it expires.

The allowlist epoch is created, and stored next to the pairing CA, the first
time an allowlist-capable binary loads the node material.
`ensure_lan_open_material` in `o-node.rs` does that for both `o node start` and
`o node pair`, so the epoch exists before any `trust.json` can be written, even
when an upgraded `o node pair` runs before the node restarts. If the epoch file
is missing while any `trust.json` exists, the node refuses to create a new
epoch and reports the error, because a fresh epoch would turn every later
leaf, forgotten ones included, into a pre-epoch leaf.

Leaves issued before the epoch were never hashed. They do carry a subject
derived from both node IDs (see "Open questions"), but this design accepts them
by their `notBefore` date until they expire (397 days at most), which keeps
existing passcode pairs working without a re-pair. This node sets `notBefore`
when it issues a leaf, so the rule depends on this node's clock. Every leaf
issued after the epoch, by either pairing path, is recorded, so it works only
while its record is active.

Two compatibility effects follow. A node that relied on the shared LAN-open key
without running `--lan-open` must run with `--lan-open` or re-pair. And
forgetting a passcode record paired before the epoch does not revoke its leaf
until that leaf expires, which matches today's behavior.

## Trust source

A tailnet attestation is what tailscaled reports for a connection's remote
address:

| Field | Meaning |
|---|---|
| stable node ID | the tailnet's durable identifier for the machine |
| node key | the WireGuard public key the packets were authenticated to |
| addresses | the node's own tailnet addresses |
| owner | the numeric user ID and login of the owning user; a tagged node is owned by its tags instead |
| sharer | set when the node is shared in from another tailnet |
| sharee flag | set in `tailscale status --json` for a device of another tailnet that can reach this node because this node is shared out |
| capabilities | application capabilities the peer holds toward this node under tailnet policy |

Exact field names depend on the installed Tailscale version, and the
`tailscale status --json` format is documented as subject to change. Read the
names from that version's `tailscale whois --json` and
`tailscale status --json` output rather than copying them from this document.

### Default policy

With no configuration, a peer is trusted when all of these hold:

1. **Exact address.** The connection's remote address is one of the addresses
   `whois` reports as the peer node's own. A range test against
   `100.64.0.0/10` and `fd7a:115c:a1e0::/48` is only a cheap first filter.
   Those ranges also contain Tailscale service addresses (`100.100.100.100`,
   `fd7a:115c:a1e0::53`), the 4via6 subnet-routing range
   (`fd7a:115c:a1e0:b1a::/64`), and addresses that other software and some
   internet providers use inside `100.64.0.0/10`.
2. **Attested.** `whois` succeeds for that address.
3. **Same owner.** The peer is owned by the same user as the local node,
   compared by the tailnet's numeric user ID, never by login name.
4. **Untagged.** The peer is not a tagged node. A tagged local node has no
   owning user, so under the default policy it trusts no peer.
5. **Not shared.** `whois` reports no sharer for the peer, and
   `tailscale status --json` does not mark it as a sharee node.

### Options

Policy lives in `$XDG_CONFIG_HOME/ostadix/autopair.toml`, otherwise
`~/.config/ostadix/autopair.toml`. Every key is optional. The values below are
the defaults, except where a comment says "example".

```toml
enabled = true                  # auto-pairing on; `o node autopair off` writes false
allow_tags = []                 # example: ["tag:example"]
allow_user_ids = []             # example: [123456789012345]
trust_capability = false        # see below
require_tailnet_lock = false    # see below
replace = "same-tailnet-node"   # or "never"; see "Identity changes"
blocked_nodes = []              # tailnet stable node IDs; managed by `o node autopair block`
suspended_retention_days = 30
```

The whole rule, written out:

```text
trusted(peer) =
      exact_address(peer) and attested(peer) and not_shared(peer)
  and peer.stable_node_id not in blocked_nodes
  and ( same_owner(peer)                                   # rules 3 and 4
        or (peer is untagged and peer.user_id in allow_user_ids)
        or (peer is tagged and peer.tags intersect allow_tags)
        or (trust_capability and peer holds "leeostadi.com/cap/ostadix-node") )
  and (not require_tailnet_lock or tailnet lock is enabled locally)
```

Here `same_owner(peer)` means the local node and the peer are both untagged and
have the same numeric user ID.

- `allow_user_ids` takes numeric IDs because login names are display data.
  `o node autopair status` prints the local owner's ID and each peer's ID.
- `trust_capability` is off by default. When on, a tailnet grant carrying the
  application capability `leeostadi.com/cap/ostadix-node` admits the peer in
  place of rules 3 and 4; rules 1, 2, and 5 still apply. Turning it on hands
  the decision of who can run code on this node to the tailnet policy file and
  everyone who can edit it, since policy can grant the capability to any node,
  tagged or owned by any user. Grants are one-way: `whois` shows what the peer
  holds toward this node, so mutual pairing needs the grant in both directions.
- `require_tailnet_lock` makes auto-pairing run only while the local client
  reports Tailnet Lock enabled. Tailnet Lock means the coordination server
  cannot introduce an unsigned node key. It does not stop a compromised
  coordination server from changing the owner, tags, sharing, or capabilities
  it reports for a node whose key is already signed. Pre-signed auth keys
  (`tailscale lock sign <auth-key>`) also let a device join without a signing
  node taking part at join time.

With no file present, the defaults apply and auto-pairing is on. On an install
that already holds paired peers when this ships, the first `o node start` that
runs the worker prints a one-line notice saying auto-pairing is on and how to
turn it off.

## Lifecycle

| DHCP | Auto-pairing |
|---|---|
| discover | follow the tailnet peer list for online peers that pass policy |
| offer | the peer's tailnet pairing listener answers with `server-hello`: its node ID, receipt key, and stable node ID |
| request | the initiator sends its identity bundle |
| acknowledge | each side verifies the other's transcript signature, then issues the other's client certificate |
| lease renewal | a `renew` exchange reissues client certificates before expiry while attestation still passes |
| release | a peer that leaves the tailnet or stops passing policy is suspended |

### Background worker

`o node start` runs an auto-pair worker inside the detached node whenever
`enabled` is true.

- If tailscaled is not reachable, the worker waits and probes every 30 seconds,
  so a tailscaled that starts later turns auto-pairing on without a restart.
  `o node autopair status` says it is waiting.
- The worker reads the peer list, then follows tailnet changes through
  tailscaled's notification stream. Where that stream is unavailable it polls
  every 30 seconds. That 30 seconds is the discovery interval used below.
- **Who starts.** A node starts an exchange with an online, policy-passing peer
  when it has no usable record for that peer's stable node ID, or when renewal
  is due. When both sides could start, the side with the lower stable node ID
  starts at once and the other waits a 60-second grace period first. A
  reinstalled node, which has lost its records, therefore always starts within
  that grace period, even when its peer still holds an active record.
- **One exchange per peer.** Each node holds one lock per peer stable node ID,
  shared by both roles. If a node is initiating toward a peer and an inbound
  exchange from that same peer arrives, the exchange started by the lower
  stable node ID continues. The lower side refuses the inbound attempt with
  `busy`; the higher side abandons its own outbound attempt and serves the
  inbound one. The losing attempt is refused before any bundle is exchanged,
  so it leaves nothing behind.
- **Keys ready in advance.** Each node keeps one per-peer client key
  generated in the background, so no exchange waits on RSA-3072 key generation
  inside a 10-second read timeout.
- **Backoff.** Failures back off per peer, exponentially with jitter, capped at
  10 minutes. A peer's backoff resets only when that peer's own entry changes:
  its addresses, online state, owner, tags, or stable node ID. A peer with no
  listener on the tailnet pairing port is remembered as `no listener` and
  retried at the cap or when its entry changes, so a device that does not run
  Ostadix costs one connection attempt every 10 minutes.
- The worker only dials addresses that satisfy rule 1, and only on port 7341.

### Tailnet pairing listener

- One fixed port, 7341, bound only on the node's own tailnet addresses (IPv4
  and IPv6). It never binds the wildcard address and never falls back to 7340.
  The node service, bootstrap, and discovery ports are 7337 to 7339, and
  `o node pair` binds `0.0.0.0:7340` by default. On Linux, a listener holding a
  specific address on 7340 would make that wildcard bind fail with "address in
  use".
- The listener rebinds when the node's tailnet addresses change.
- Before reading any frame, it calls `whois` on the remote address and applies
  policy, including `blocked_nodes`. A connection that fails is closed without a
  protocol response.
- It rate-limits each remote node and takes the per-peer lock before sending
  `server-hello`.

## Protocol: `ostadix.tailnet-pairing/v1`

Suite: `tailnet-whois+sha256+ed25519`.

The channel is a TCP connection between two tailnet addresses. WireGuard
already authenticates and encrypts it to the two node keys, so no
passcode-derived key is needed. The protocol binds the exchange to both
attested tailnet identities and to both Ostadix identities.

**Framing** follows passcode pairing: a 4-byte big-endian length, then one
JSON object of at most `MAX_LAN_PAIRING_FRAME_BYTES` (512 KiB), tagged by a
`message` field with kebab-case names, the way `PairingFrameV1` is tagged.
`write_frame` and `read_frame` in `pairing.rs` accept only `PairingFrameV1`
today, so they need to become generic over the frame type. Each read times out
after 10 seconds. The whole exchange has a 60-second deadline, which is new
code: `DEFAULT_LAN_PAIRING_TIMEOUT` is declared in `pairing.rs` but not used,
and passcode pairing sets only per-read and per-write timeouts. Nonces are 32
random bytes, hex-encoded.

Either side may send `{"message": "abort", "reason": "..."}` and close at any
point before it commits. Reason codes: `busy`, `policy`, `attestation`,
`stable-id-mismatch`, `own-identity`, `conflict`, `old-node-listed`,
`known-passcode`, `bad-bundle`, `bad-signature`, `bad-certificate`,
`timeout`. They appear in `o node autopair status`.

### Frames

The values below are placeholders that show shape only.

1. **`server-hello`**, responder to initiator, sent as soon as the connection
   passes `whois` and policy. It tells the initiator who answered before any
   bundle is exchanged.

   ```json
   {
     "message": "server-hello",
     "schema": "ostadix.tailnet-pairing/v1",
     "suite": "tailnet-whois+sha256+ed25519",
     "responder_nonce": "<64 hex digits>",
     "responder_node_id": "<responder Ostadix node ID>",
     "responder_receipt_public_key": "<as in PairingPublicIdentityV1>",
     "responder_tailnet_node": "<responder stable node ID>",
     "initiator_tailnet_node": "<stable node ID the responder's whois returned>",
     "record": "none"
   }
   ```

   `record` is `tailnet` when the responder holds a tailnet record for the
   initiator's stable node ID, otherwise `none`. The initiator checks that
   `initiator_tailnet_node` is its own stable node ID, that
   `responder_tailnet_node` matches its own `whois` of the address it dialed,
   and that the responder's node ID and receipt key are not its own. It then
   chooses `pair` or `renew` under "Retries, renewal, and known peers".

2. **`client-hello`**, initiator to responder.

   ```json
   {
     "message": "client-hello",
     "mode": "pair",
     "initiator_nonce": "<64 hex digits>",
     "initiator_tailnet_node": "<initiator stable node ID>",
     "responder_tailnet_node": "<responder stable node ID as the initiator's whois returned>",
     "bundle": { "node_id": "...", "server_name": "...", "service_port": 7337,
                 "supports_v2": true, "server_ca_pem": "...",
                 "client_issuer_ca_pem": "...", "client_csr_pem": "...",
                 "node_receipt_public_key": "..." }
   }
   ```

   `mode` is `pair` or `renew`. The responder checks that
   `initiator_tailnet_node` matches its `whois` result, that
   `responder_tailnet_node` is its own, that the bundle passes
   `PairingPublicIdentityV1::validate`, and that the bundle's node ID, receipt
   key, server CA, and client-issuer CA each differ from its own. It then
   applies "Identity changes" and "Retries, renewal, and known peers".

3. **`server-bundle`**, responder to initiator: the responder's bundle and its
   signature over the transcript.

   ```json
   { "message": "server-bundle", "bundle": { "...": "..." }, "signature": "<hex>" }
   ```

   The initiator validates the bundle, checks that its node ID and receipt key
   equal those in `server-hello` and differ from its own, applies the same
   record rules, and verifies the signature with the bundle's receipt key. Only
   then does it issue a client certificate for the responder's CSR.

4. **`client-finish`**, initiator to responder: the initiator's signature and
   the certificate it issued.

   ```json
   { "message": "client-finish", "signature": "<hex>", "issued_certificate_pem": "..." }
   ```

   The responder verifies the signature and checks that the certificate chains
   to the initiator's client-issuer CA and carries the public key of its own
   CSR. It then issues the initiator's certificate, commits (stores the record,
   the sidecar, and the issued leaf's hash), and only then sends:

5. **`server-finish`**, responder to initiator.

   ```json
   { "message": "server-finish", "issued_certificate_pem": "..." }
   ```

   The initiator checks the certificate the same way and commits.

### Transcript and signatures

The transcript is the `serde_json` encoding of one struct with its fields in
this order, the same way `canonical_transcript` builds the passcode transcript:

```text
schema, suite, mode, responder_nonce, initiator_nonce,
initiator_tailnet_node, responder_tailnet_node,
initiator_bundle, responder_bundle
```

Each side signs `signing_preimage(label, SHA-256(transcript))` with the
receipt key it is asking the peer to pin. `signing_preimage` is defined in
`crates/ostadix-api/src/canonical_cbor.rs` and is what
`hosted_remote/v2/crypto.rs` uses for journal signatures. The labels differ by role and follow the repository's NUL-terminated
style:

- responder: `OSTADIX/TAILNET-PAIRING/RESPONDER/V1\0`
- initiator: `OSTADIX/TAILNET-PAIRING/INITIATOR/V1\0`

Separate role labels, together with the rule that the two bundles differ in
node ID, receipt key, and both CAs, stop either side from passing the other's
signature off as its own. The receipt key is the V2 journal key, which now
signs in two protocols. The distinct domain labels keep a pairing signature
from ever verifying as a journal entry, and the reverse.

The exchange ID is the hex SHA-256 of the transcript. Both records store it, so
a test can confirm that both sides hold certificates from the same exchange.

### Commit rules

- No certificate is issued before the issuing side has verified the other
  side's signature and finished its record checks.
- The responder commits after verifying `client-finish`, before sending
  `server-finish`. The initiator commits after receiving `server-finish`.
- A leaf enters the allowlist only when its record commits. A certificate
  issued in an exchange that later aborts was never recorded, and since it was
  issued after the allowlist epoch, it is refused.
- If `server-finish` is lost, the responder holds a record the initiator lacks.
  The initiator, lacking a record, starts again. The responder treats that as
  a retry with the same pins (next section) and replaces its record, which also
  drops the unused leaf from its allowlist.

Private keys never cross the connection, exactly as in passcode pairing.

## Retries, renewal, and known peers

A conflict means an existing record for the same Ostadix node ID or the same
tailnet stable node ID whose pins differ from the presented bundle. Equal pins
are not a conflict. The ordinary store path refuses any change to a record's
address, certificate, or key, so the same-pins cases below go through
`replace_paired_lan_peer`. That function runs `write_paired_lan_peer` in
replace mode and compares no pins; it is the same call passcode `--replace`
uses to change them. The caller must therefore confirm that all four pins are
equal before calling it, except in the cases under "Identity changes".

- **Tailnet record, same pins** (a retry after a half-finished exchange, or a
  renewal): the exchange proceeds and commits through
  `replace_paired_lan_peer`.
- **Renewal.** Client certificates are valid for 397 days. Within 30 days of
  expiry, the worker runs a `renew` exchange. `renew` requires the pins on both
  sides to equal the recorded pins, and it uses fresh per-peer client keys and
  CSRs. The allowlist keeps the previous leaf, meaning the leaf the peer last
  presented before the renewal, until the peer first presents the new one or
  until the previous one expires.
- **Retries of a pending pairing** may reuse the same per-peer client key,
  which avoids generating a new RSA-3072 key on every attempt.
- **Passcode record, same pins** (a passcode-paired peer that is also on the
  tailnet): nothing is issued and nothing is downgraded. Whichever side finds
  the record sends `abort` with reason `known-passcode`. Both sides show the
  peer as `known-passcode` and do not try again until that record changes. The
  record keeps `trust_source = passcode` and the passcode rules.
- **Conflicts** abort with reason `conflict`. The worker records the conflict
  for that peer and does not retry until the peer's entry or the record
  changes, so a conflict never loops.
- Passcode records are never renewed or modified by this protocol. A passcode
  pair that lost state on one side is repaired with passcode pairing, using
  `--replace` on both sides as ZERO_CONFIG_LAN.md describes. To move a passcode
  pair to tailnet trust instead, forget it on both sides with
  `o node autopair forget`.

## The peer record

Today each paired peer is a directory under `$XDG_CONFIG_HOME/ostadix/peers`,
otherwise `~/.config/ostadix/peers`, holding `peer.json` (`StoredLanPeerV1`),
`ca.pem`, `client-cert.pem` (the certificate issued to this node),
`client-key.pem`, and `node-signing-public.v2`. The leaf this node issued to
the peer is not stored.

`peer.json` cannot gain fields. `StoredLanPeerV1` rejects unknown fields, and
`list_stored_lan_peers` fails the whole listing when one record does not load,
so a new field would break every older reader after a rollback. The new state
goes in a sidecar file, `trust.json`, in the same directory. Older readers open
only the files they name, so they ignore it.

Replacing a record must not lose the sidecar. `install_paired_replacement`
moves the old peer directory aside, swaps in a staged directory, and deletes
the old one, and `write_paired_peer_directory`, which fills the staged
directory, writes only the five record files today. `trust.json` is therefore
written into the staged directory too, so it is swapped in together with
`peer.json` and no crash can leave a record without it. An older binary that
runs `--replace` after a rollback still writes only the five files. That record
then reads as a passcode record, and because its new leaf was issued after the
epoch but never recorded, the allowlist refuses the leaf once the newer binary
returns. Such a pair needs one passcode re-pair after rolling forward.

```json
{
  "schema": "ostadix.lan-peer-trust/v1",
  "trust_source": "tailnet",
  "state": "active",
  "state_reason": null,
  "exchange_id": "<64 hex digits>",
  "issued_leaf_sha256": ["<64 hex digits>"],
  "tailnet_stable_node_id": "<stable node ID>",
  "tailnet_user_id": 123456789012345,
  "tailnet_node_name": "<tailnet machine name>",
  "committed_at": "2026-01-01T00:00:00Z",
  "attested_at": "2026-01-01T00:00:00Z"
}
```

- `trust_source` is `passcode` or `tailnet`. It records how the pairing was
  authenticated. `security_mode` in `peer.json` keeps describing the transport.
  Tailnet records use `paired-public-key`, the same value passcode records use,
  because the transport result is identical.
- `state` is `active`, `suspended`, or `unattested`, with a reason.
- `issued_leaf_sha256` holds the current leaf and, during a renewal, the
  previous one.
- `committed_at` is set once, when the record commits, and never changes.
  `attested_at` is the time of the last successful attestation and is
  refreshed by the sweep.
- Passcode pairing writes the sidecar too, from the time this ships, so its
  leaves are allowlisted exactly. A record without a sidecar is a passcode
  record from before the epoch, a legacy LAN-open record, or a record an older
  binary rewrote.

Events such as replacements, moves, suspensions, and conflicts are appended to
`$XDG_STATE_HOME/ostadix/autopair/events.jsonl`, otherwise
`~/.local/state/ostadix/autopair/events.jsonl`. The worker also writes its
current view to `status.json` in the same directory.

`o node list` shows each peer's node ID, trust source, and state, plus the
tailnet machine name and stable node ID for tailnet records.

## Staying correct over time

- **Tailnet records are usable only over the tailnet.** For them the resolver
  offers only the peer's own tailnet addresses and ignores UDP discovery
  results. An inbound connection presenting a tailnet record's leaf must come
  from one of that peer's own tailnet addresses, or it is refused. Every use of
  a tailnet record therefore passes through `whois`.
- **Every inbound connection** presenting a tailnet record's leaf must `whois`
  to the recorded stable node ID, and the peer must still pass policy. A
  definite mismatch (a different node, owner, tags, or sharing) is refused and
  suspends the record. A `whois` error or timeout is refused without
  suspending.
- **tailscaled unreachable.** Tailnet records become `unattested`: refused
  inbound and skipped outbound, but not suspended. They return to `active` when
  attestation works again. Since these records only use tailnet paths, nothing
  that worked is lost.
- **A sweep** runs every 10 minutes and whenever a peer's entry changes. It
  suspends records whose tailnet node is gone, changed owner, became tagged or
  shared, no longer passes policy, or is blocked. It reactivates them when
  attestation passes again. A record whose tailnet node has been absent for
  `suspended_retention_days` is deleted, which also cleans up after ephemeral
  nodes.
- **Records that are not active are skipped everywhere a stored peer is
  chosen:** the `octl` resolver (`choose_stored_peer` and its callers) and the
  project mesh scheduler (where `project_mesh.rs` lists stored peers). The leaf
  allowlist refuses their certificates inbound.

## Identity changes

The store keeps one directory per Ostadix node ID, and each tailnet record is
bound to one tailnet stable node ID. An exchange can disagree with the store in
two ways.

**Same tailnet stable node ID, different pins** (a reinstalled machine, which
usually also has a new node ID). When the existing record for that stable node
ID came from `tailnet`, the new identity replaces it automatically if all of
these hold:

- `replace` is not `"never"`;
- the exchange verified, so the new identity proved its receipt key;
- the old identity no longer answers. Before replacing, the node connects to
  the peer's tailnet address on the recorded service port. If the server there
  presents a certificate that verifies against the old pinned server CA and
  server name, the old identity is still alive on that machine, so the
  replacement is refused and reported.

The new record is written first and the old directory is removed after it. A
sweep that finds two records bound to one stable node ID keeps the one with
the later `committed_at` and removes the other, which covers a crash in
between.
Every automatic replacement is logged with the old and new pins and shown in
`o node autopair status`.

**Same Ostadix node ID, different tailnet stable node ID:**

| Pins compared with the record | Old tailnet node | Result |
|---|---|---|
| equal | still in the peer list | refused with `old-node-listed`; the record stays as it is, and status says the old device has to be removed from the tailnet first |
| equal | no longer listed | the record moves to the new stable node ID (a re-registered machine that kept its Ostadix state) |
| different | either | abort with `conflict`; the existing record is suspended with reason `node-id-claimed`, and status names both tailnet nodes until a person runs `forget` or `block` |

An equal-pins move requires the exchange to prove possession of the
already-pinned receipt key, which the transcript signature does, and the new
node to pass policy.

**Everything else:** a new stable node ID with a node ID that has no record is
a new node and pairs as new. A record whose tailnet node has disappeared stays
suspended until retention deletes it or `o node autopair forget` removes it.
Any other conflict, such as a passcode record with different pins, fails closed
as it does today, and passcode pairing with `--replace` on both sides remains
the override.

Ostadix node IDs are chosen by the nodes themselves
(`ostadix-<host>-<random>`), so a trusted peer could claim another node's ID
first. The table turns that into a reported conflict rather than a silent
swap. A trusted peer can use the same rule to suspend another node's record,
which is a denial of service by a node that could already run code here; the
alternative, routing work to whichever identity paired first, is worse. Two
more rules keep a claimed ID from redirecting work:

- Auto-pairing never writes the preferred node. Passcode pairing calls
  `remember_preferred_pair` today; background pairings must not, or every one
  of them would move the preference.
- With more than one usable paired peer and no saved preference, any command
  that has to pick a node without `--node` stops and lists the candidates,
  instead of taking the first node ID in sort order as `choose_stored_peer`
  does today.

## Commands

`o node autopair` is handled by `o-node`. It is added to the `o-node` list in
`src/bin/o-cli/native_dispatch.rs` (otherwise it would fall through to `octl`)
and to the help text in `src/bin/o-cli.rs`. The detached node has no control
socket, so the subcommands reach it through files and signals:

- `on` and `off` write `enabled` in `autopair.toml`, then send `SIGHUP` to the
  running node, which reloads `autopair.toml`.
- `now` sends `SIGUSR1`, which runs one discovery pass.
- `status` reads `status.json` and the event log.
- `forget NODE_ID` deletes the record and its allowlist entries. If the peer
  still passes policy, the worker pairs it again from scratch.
- `block NODE_ID` forgets the record and adds the peer's stable node ID to
  `blocked_nodes`. `unblock NODE_ID` removes it.

The node handles only `SIGINT` and `SIGTERM` today, so `SIGHUP` and `SIGUSR1`
are new. Where signals are unavailable, changes apply at `o node restart`.

```bash
o node start                    # unchanged; also runs the auto-pair worker
o node list                     # adds trust source, state, tailnet name, and stable node ID
o node autopair status          # tailscaled reachability, policy in force, per-peer state, event log
o node autopair off             # stop auto-pairing on this node; existing records stay
o node autopair on
o node autopair now             # run one discovery pass now
o node autopair forget NODE_ID  # remove the record; re-pairs if the peer still passes policy
o node autopair block NODE_ID   # remove the record and never auto-pair that tailnet node again
o node autopair unblock NODE_ID
```

Example with two nodes owned by the same tailnet user:

```bash
# on node A and on node B
o node start

# on either node, within 90 seconds
o node list
o node run --node NODE_ID examples/hello.O
```

Example `o node autopair status` output, showing shape only:

```text
tailscaled      reachable
policy          default (same owner, untagged, not shared)
tailnet lock    not required
local owner     user 123456789012345

peer            node id          trust     state
node-b          <node ID>        tailnet   active
node-c          -                -         no listener, next try in 10m
node-d          -                -         refused: policy (different owner)
```

## Failure behavior

Auto-pairing fails closed and never blocks the passcode path.

- **tailscaled absent or unreachable:** the worker waits and probes every 30
  seconds, tailnet records are `unattested`, and status says why.
- **`whois` error or timeout:** the connection is refused, nothing is
  suspended, and the worker retries with backoff.
- **Policy mismatch:** no pairing; the reason is recorded for that peer.
- **Remote address that is not the peer's own tailnet address:** refused
  before any frame is read.
- **Port 7341 unavailable:** status reports it, and passcode pairing is
  unaffected.
- **Userspace-networking tailscaled:** the node sees connections from a local
  proxy instead of the peer's tailnet address. This is unsupported in v1 and
  reported as such.

## Trust assumptions

- **The coordination server** is trusted to bind node keys to owners, tags,
  sharing, and capabilities. `require_tailnet_lock` removes its ability to add
  an unsigned node key, and nothing more.
- **Trusted means able to run code.** Pairing does not restrict placement, so a
  trusted peer can run work on the node. The policy decides who can do that.
- **Who can make a node trusted:** anyone who can add a device under the
  owner's login, which includes whoever controls that login's identity
  provider; with `allow_tags`, anyone who can apply those tags; with
  `trust_capability`, anyone who can edit the tailnet policy file.
- **Any process on a trusted tailnet node** can run this protocol and present
  any Ostadix identity, not only the Ostadix node on that machine. Turning
  auto-pairing off on that machine does not change this. The protection has to
  be set on the other nodes: tag or block the machine (tagged nodes are not
  trusted by default), and set `replace = "never"` where automatic replacement
  is unwanted. The liveness check under "Identity changes" stops a replacement
  only while the real node is running.

## Mapping onto the code

- `crates/ostadix-api/src/hosted_remote/pairing.rs`: `accept_pairing_once` and
  `join_pairing_once` combine SPAKE2 authentication with the bundle, CSR, and
  certificate exchange. Factor the exchange out, so passcode SPAKE2 and tailnet
  attestation become two authenticators in front of one exchange. Reuse
  `PairingPublicIdentityV1`, the framing (with `write_frame` and `read_frame`
  made generic over the frame type), and the transcript approach.
- New `crates/ostadix-api/src/hosted_remote/tailnet.rs`, registered in
  `hosted_remote/mod.rs`: the tailscaled client (status, `whois`, notification
  stream), policy evaluation, the attestation type, the frames, the transcript,
  the role labels, and `DEFAULT_TAILNET_PAIRING_PORT = 7341`. It uses the local
  API socket where one exists and the `tailscale` CLI otherwise.
- `crates/ostadix-api/src/hosted_remote/lan.rs`: the `trust.json` sidecar,
  written by `write_paired_peer_directory` into the staged directory so that
  `install_paired_replacement` swaps it with the record; the tailnet peer list
  as a discovery source for tailnet records only; same-pins updates through
  `replace_paired_lan_peer` after the caller has compared the pins; and
  skipping records that are not active.
- `crates/ostadix-api/src/hosted_remote/tls.rs`: in
  `build_server_config_for_alpns`, wrap the existing `WebPkiClientVerifier`
  with the allowlist check.
- `crates/ostadix-api/src/hosted_remote/node.rs`: on the accept path, the
  per-connection `whois` check for tailnet records.
- `src/bin/o-node.rs`: the worker, the listener, the `SIGHUP` and `SIGUSR1`
  handling, the `autopair` subcommands, the allowlist epoch, and passcode
  pairing writing the sidecar from `verify_and_store_pairing`.
- `src/bin/octl.rs`: skip records that are not active, require `--node` when
  the choice is ambiguous and nothing is preferred, and add the new `node list`
  columns.
- `crates/ostadix-api/src/hosted_remote/project_mesh.rs`: skip records that are
  not active.
- `src/bin/o-cli/native_dispatch.rs` and `src/bin/o-cli.rs`: route `autopair`
  to `o-node`.
- `src/command_catalog.rs`: list `node autopair` with the other `o-node` node
  lifecycle and saved-state commands.

## Documents this changes

Once implemented, these statements in docs/ZERO_CONFIG_LAN.md stop being true.
Line numbers are at `e6bfcc5`. Update them in the same change.

- Lines 95 to 97: with several paired nodes and no preference, Ostadix
  "chooses a stable, deterministic first node". It now stops and lists the
  candidates.
- Lines 130 to 133: the pinned identity coordinates "are immutable", and
  conflicting material "fails closed instead of silently replacing the pair".
  Tailnet records can now be replaced or moved under the bounded rules in
  "Identity changes".
- Lines 135 to 137: renewal, or recovery when state persisted on one machine,
  "requires a fresh offer with explicit replacement enabled on both sides".
  Tailnet records now renew and recover automatically.
- Lines 149 to 157: the resolver pipeline uses UDP discovery and the
  remembered last endpoint, and selects "the requested, remembered, or
  deterministic" node. For tailnet records it now uses only the peer's tailnet
  addresses, it skips records that are not active, and it never picks a
  deterministic first node.
- Lines 196 to 199: spoofed advertisements "cannot replace the stored identity
  pins". Tailnet records can now be replaced automatically under the bounded
  rules in "Identity changes".
- Lines 211 to 215: "There is no leaf allowlist, unpair operation, or
  revocation mechanism". The allowlist, `forget`, `block`, and suspension now
  exist, with the pre-epoch exception.
- Lines 220 to 222: pairing "does not create a persistent background
  connection, replicated membership service". The auto-pair worker now runs in
  the background, although it still opens connections only to pair.
- Lines 296 to 297: "`o node pair` is intentionally foreground and temporary".
  Pairing now also happens in the background.

## Acceptance

Positive:

- Two nodes with the same owner, each started with `o node start` and nothing
  else, list each other as paired with trust source `tailnet` within 90 seconds
  (one discovery interval plus the grace period), and both records carry the
  same exchange ID.
- Renewal keeps all four pins and swaps the leaves. The previous leaf is
  refused once the peer has presented the new one.
- A reinstalled node with the same tailnet stable node ID replaces its old
  record automatically, and the replacement appears in the event log.
- A re-registered node that kept its Ostadix state moves its record once the
  old device is removed from the tailnet.
- A tailscaled started after `o node start` turns auto-pairing on without a
  restart.
- Passcode pairs made before the upgrade keep working.

Negative controls, each retaining its exact refusal reason:

- A peer with a different owner, including one that shares only a login name.
- A node shared in from another tailnet; a sharee node.
- A tagged peer not in `allow_tags`; any peer of a tagged local node under the
  default policy.
- A peer holding the capability while `trust_capability` is off; a capability
  granted in one direction only.
- `whois` unavailable: refused, not suspended.
- A remote address that is not the peer's own tailnet address: a subnet-routed
  address including 4via6, a Tailscale service address, a LAN address.
- A claimed stable node ID that disagrees with `whois`.
- A replayed `server-hello` or `client-hello` on a new connection; a responder
  or initiator that returns the other side's own signature; a bundle equal to
  the receiver's own.
- Simultaneous initiation from both sides: exactly one exchange completes, and
  both records carry its exchange ID.
- A passcode-paired peer with the same pins: `known-passcode`, nothing issued,
  no retry loop.
- A passcode-paired record with different pins: fails closed, no retry loop.
- A second tailnet node presenting an existing Ostadix node ID with equal pins
  while the old device is still listed: `old-node-listed`, record unchanged.
- A second tailnet node presenting an existing Ostadix node ID with different
  pins: `conflict`, and the existing record is suspended as `node-id-claimed`.
- A reinstall replacement while the old identity still answers: refused.
- A same-pins retry, a renewal, and an automatic replacement each leave the
  record with its `trust.json`.
- A node removed from the tailnet: suspended, refused inbound, and skipped by
  the resolver and the mesh scheduler.
- A tailnet record used over the LAN: refused.
- A certificate from an aborted exchange: refused.
- A certificate of a suspended or forgotten peer: refused by the allowlist.
- The shared LAN-open leaf without `--lan-open`: refused.
- A passcode offer left open while the worker runs: never consumed.
- A command that has to pick a node without `--node`, with two usable peers
  and no preference: stops and lists the candidates.

## Open questions

- Tailscale's phone and tablet clients appear not to expose tailscaled's local
  API to other apps (only a forum thread says so). Nodes on those devices keep
  passcode pairing.
- Userspace-networking tailscaled could be supported later. It needs `whois`
  called with the full address and port, a listener on localhost, and outbound
  connections through tailscaled's SOCKS5 or HTTP proxy.
- Should installs that already hold paired peers get auto-pairing on with a
  notice, as written here, or stay off until `o node autopair on`?
- Should `require_tailnet_lock` default on when the tailnet already uses
  Tailnet Lock?
- The capability name `leeostadi.com/cap/ostadix-node` should be settled before
  v1, since it ends up in users' policy files.
- Leaves issued before the allowlist epoch can be matched to records after
  all. Passcode pairing sets the CSR subject to `CN=ostadix-pair-` plus the hex
  of the first 12 bytes of a SHA-256 digest of the two node IDs (`o-node.rs`,
  near line 1120), and the issued leaf copies it. Accepting a pre-epoch leaf
  only while the record its subject names is active would let `forget` revoke
  those pairs too. The subject comes from the requester's CSR, so this needs a
  look at how the issuer checks it. Rotating the pairing CA is the blunter
  alternative.
- Headscale and other compatible control servers should work unchanged, since
  attestation is read from the local client. This needs one test.
