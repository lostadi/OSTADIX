# olink DRMN: tailnet auto-pairing (schematic)

Status: design proposal, not implemented. Written 2026-12-17, revised the same
day after two rounds of independent review against the code at `e6bfcc5`, then
extended to admit more than one kind of credential ("More than one way in") and
revised again after a review of that extension.
Builds on [docs/ZERO_CONFIG_LAN.md](docs/ZERO_CONFIG_LAN.md), which describes
passcode pairing, discovery, the resolver pipeline, and storage.

olink DRMN (`olink-drmn` where an identifier is needed) is the subsystem this
document describes; DRMN is the four letters of "doorman" (see "More than one
way in"). It is separate from o-link, the tool that writes a whole codebase out
as one script and loads it back, because its function differs.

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

Tailnet attestation is the main credential but not the only one. "More than one
way in" lists the others and the bar every one of them has to clear.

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
- Passcode pairing remains the fallback whenever no other credential applies,
  for example for a peer owned by someone else that holds no key this node
  accepts. The auto-pair worker never connects to the passcode port 7340, so it
  cannot consume a passcode offer.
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
issued after the epoch, by any pairing path, is recorded, so it works only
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
blocked_nodes = []              # see below; managed by `o node autopair block`
suspended_retention_days = 30
disabled_credentials = []       # example: ["owner-keys"]; see "More than one way in"
owner_key_urls = []             # example: ["https://keys.example.com/owner.keys"]
ticket_renewal = true           # false keeps the 397-day backstop; see below
```

The whole tailnet rule, written out:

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
- `blocked_nodes` takes tailnet stable node IDs, Ostadix node IDs, and key
  fingerprints (`SHA256:...`). A blocked stable node ID or node ID ends any
  exchange with that peer, whichever credential would otherwise admit it: the
  listener gate closes a blocked stable node ID's connection without a
  response, and a side that reads a blocked node ID in a hello aborts with
  `policy`. A blocked key fingerprint only stops counting as a credential.
  Proofs made with that key are ignored, and the sweep drops the key from every
  record and suspends any record left with no credential. It never ends an
  exchange or forgets a record: a signer sends proofs for all its usable keys
  without knowing which one is blocked, and a thief would simply leave the
  blocked one out.
- `ticket` is on only while `ticket_renewal` is true and `ticket` is not in
  `disabled_credentials`. Either switch turns it off, which keeps the 397-day
  certificate expiry as a backstop (see "Retries, renewal, and known peers").

With no file present, the defaults apply and auto-pairing is on. On an install
that already holds paired peers when this ships, the first `o node start` that
runs the worker prints a one-line notice saying auto-pairing is on and how to
turn it off.

## More than one way in

olink DRMN behaves like a friendly doorman. Tailnet attestation is the license,
an SSH key the peer already holds is the passport, an existing pairing record
is the ticket, and the passcode is the doorman calling upstairs. It tries every
valid credential it can find, so a pairing happens whenever any one of them
holds, and it never lowers the bar to get there.

### The bar

Every credential has to prove, for its own direction, that the peer may run
code on this node. There are two ways to prove that:

- **Ownership.** An authority the owner already relies on says the machine is
  the owner's: tailnet same-owner attestation under the policy above, the
  passcode, or an opt-in list of the owner's keys.
- **Existing power.** The peer can already run code here, so admitting it
  grants nothing new: an `authorized_keys` entry that sshd honors as a plain
  login to the account the node runs as (see "Entries sshd honors"), or an
  active pinned record whose receipt key the peer proves it holds, which is the
  `ticket`. A ticket only renews or repairs that record: it extends an existing
  grant and never widens it.

Anything that proves neither is refused, however convenient: a host key in
`known_hosts` (it shows the peer was seen before, not that it may run code
here), sharing a LAN or a Wi-Fi network, UDP discovery, a matching hostname,
and an introduction from another peer (see "Open questions").

### Credentials

| Credential | Proves | How it is checked | Stops counting when |
|---|---|---|---|
| `tailnet` (license) | ownership | `whois` plus the policy above | the owner, tags, or sharing change, or the node leaves the tailnet |
| `ssh-key` (passport) | existing power | an SSHSIG proof whose key appears in an `authorized_keys` entry that sshd honors for the account the node runs as | the entry is removed, sshd stops honoring it, or its fingerprint is blocked; the sweep notices within 10 minutes |
| `ticket` | existing power | both sides' transcript signatures verify against the receipt keys pinned in an active record, and the peer's client-issuer CA is unchanged | it never creates or widens a record, so it lasts only as long as the record it renews; `ticket_renewal = false` or `disabled_credentials` turns it off |
| `owner-keys` (opt-in) | ownership | the same SSHSIG proof, against a cached copy of the lists in `owner_key_urls` | the key leaves the list, seen at the next hourly refresh, or its fingerprint is blocked |
| `passcode` (calling upstairs) | ownership | SPAKE2, unchanged | the record is forgotten, as today |

- **`ssh-key`.** The peer signs the 32 raw bytes of SHA-256(transcript) with an
  SSH private key in SSHSIG format (`ssh-keygen -Y sign`), under the namespace
  of its role: `ostadix-pairing-responder-v1@leeostadi.com` for the responder
  and `ostadix-pairing-initiator-v1@leeostadi.com` for the initiator. The
  verifier builds an allowed-signers list from the entries that qualify under
  "Entries sshd honors" and checks the proof the way `ssh-keygen -Y verify`
  does. The signer offers one proof for each usable key it holds, at most four:
  unencrypted key files of the account, or keys in the account's own agent. A
  forwarded agent that the node can recognize never signs (see "Trust
  assumptions" for one it cannot). `serve-stdio`, and any node process that was
  started with `SSH_CONNECTION` set, ignore `SSH_AUTH_SOCK`. Any other node
  process looks up the process listening behind the agent socket, through
  `SO_PEERCRED` on Linux or `LOCAL_PEERPID` on macOS, and refuses the agent if
  that process is a known forwarder: sshd, `sshd-session`, dropbear, or
  tailscaled, since Tailscale SSH can forward agents too. This is a list of
  processes to refuse, not a list of approved agents. A listener counts as
  exited, and so as no forwarder, only when its PID is nonzero and
  `kill(pid, 0)` fails with `ESRCH`. That is the case for `eval $(ssh-agent)`,
  which listens before it forks, after which the parent that listened exits. A
  listener the node cannot identify counts as a forwarder: PID 0, which the
  kernel reports when the listener is outside the node's PID namespace
  (pid_namespaces(7)), as for an agent socket mounted into a container from a
  host reached with `ssh -A`; a process that exists (`EPERM`) but whose name
  cannot be read; and a process hidden by the `hidepid` option of `/proc`. This
  also refuses a host's own agent mounted into a container, a convenience cost
  that fails safe. The check also catches a forwarded agent reached through a
  fixed symlink, as tmux setups often arrange, or imported into a service. A
  key that needs a touch to sign, such as a security key, cannot sign
  unattended and is skipped.
- **`ticket`.** It renews a record before expiry, or repairs a record one side
  lost, passcode records included. The side that still holds an active record
  admits the peer by ticket when the peer proves the pinned receipt key and
  presents the client-issuer CA that issued the client certificate stored in
  the record; a side without a record has to admit the peer by another
  credential. A ticket never changes pins, never creates or widens a record,
  and a suspended record is not a ticket. It is on only while `ticket_renewal`
  is true and `ticket` is not in `disabled_credentials`, and
  `revoke-credential ticket` suspends nothing, since no record lists `ticket`
  among its credentials.
- **`owner-keys`.** Off by default. `owner_key_urls` names HTTPS lists of public
  keys in `authorized_keys` format, for example a code host's public key list
  for the owner's account. Entries that carry options are ignored. The lists
  are cached under the state directory and refreshed every hour. A failed fetch
  keeps the cached copy for up to 7 days without suspending anything; after
  that the source is unavailable. Removing a key from a list therefore takes
  effect at the next hourly refresh, or up to 7 days later while fetches keep
  failing. The risk is real: whoever can add a key to that account can make a
  node trusted, and a key registered for pushing code now also opens nodes.
- **`passcode`.** Unchanged.

The rule under "Options" is the `tailnet` credential. A peer is admitted when
any enabled credential admits it, and `disabled_credentials` switches types
off.

### Entries sshd honors

An `authorized_keys` entry counts for `ssh-key` only when sshd would accept it
as a plain login to the account the node runs as, because only then does
admission grant nothing new. All of these must hold:

- This machine's own sshd is listening where remote key holders can reach it.
  The node first reads where sshd listens, from the configuration and the
  service definition (next item). If sshd listens only on loopback, remote key
  holders have no power, so no entry counts and no key exchange is attempted.
  Otherwise the node checks that the listener is this machine's sshd with one
  key exchange, the way `ssh-keyscan` does it: a single connection to the
  configured port, 22 by default, asking with `-t` for one host key type that
  a configured `HostKey` provides and the server's `HostKeyAlgorithms` allows,
  ed25519 first, so the exchange does not fail over a type the server will not
  offer. It connects on loopback when sshd listens on a wildcard address,
  otherwise on a listed address that is neither loopback nor a tailnet
  address. The host key the server presents must match the public half of a
  `HostKey` the sshd configuration names, by default
  `/etc/ssh/ssh_host_*_key.pub`, which anyone can read. Only root can read the
  private halves, so a server without root cannot present those keys. A check
  of the greeting would not be enough: Gitea or Forgejo on port 22 sends
  `SSH-2.0-` as well, and while requiring `SSH-2.0-OpenSSH_` stops Dropbear,
  which sends `SSH-2.0-dropbear_`, an OpenSSH that is not this machine's sshd,
  such as one in a container, still passes it. None of them holds this
  machine's host keys. Any other key, no key exchange, or no address the node
  may probe makes `ssh-key` unavailable. The node does not look for an sshd
  process, since under systemd socket activation, or launchd on macOS, none
  runs until a connection arrives, and it never probes a tailnet address,
  where Tailscale SSH may answer instead and ignores `authorized_keys`.
- The node knows how sshd is started. `-f` names another configuration file
  in place of `/etc/ssh/sshd_config`, and `-o` and `-p` override settings in
  it, so the node reads them, and the listening addresses, from the service
  definition: on Linux the systemd unit for sshd (`ssh.service` or
  `sshd.service`), with its `ExecStart` and any `EnvironmentFile` such as
  `/etc/default/ssh` that sets `SSHD_OPTS`, and under socket activation the
  socket unit's listen addresses; on macOS the launchd plist, whose `Sockets`
  entry decides where sshd listens, since launchd owns the listening socket.
  On Linux it cross-checks the running sshd's process title. sshd rewrites its
  title, so the node recognizes two shapes: the listener title of current
  releases, such as
  `sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups`, and the plain
  argument list that older releases leave in place. A title that shows no
  options means no `-f`, `-o`, or `-p`. Only those three
  are compared, most simply by building the expected title from the unit's
  `ExecStart` and comparing the strings. A title of any other shape counts as
  unreadable and only skips the cross-check. If neither the service definition
  nor a title can be read, or they disagree, `ssh-key` is unavailable. macOS
  has no such title, so there a plist that cannot be read makes `ssh-key`
  unavailable.
- The file, `~/.ssh`, and the home directory pass StrictModes-style checks:
  each is owned by the account, and none is writable by group or others. A
  symlinked file is checked at the path it resolves to.
- The sshd configuration, `/etc/ssh/sshd_config` or the file `-f` names, plus
  every file it pulls in with `Include` and any `-o` overrides, names the file
  in `AuthorizedKeysFile`, whose default is `.ssh/authorized_keys` and
  `.ssh/authorized_keys2`. With `none`, or with only root-managed paths, the
  account's own files do not count.
- No section or `Match` block that can apply to the account sets
  `PubkeyAuthentication no`, an `AuthenticationMethods` list under which
  `publickey` alone is not enough, `ForceCommand`, or `ChrootDirectory`;
  excludes the account through `AllowUsers`, `AllowGroups`, `DenyUsers`, or
  `DenyGroups`; or, when the account is root, sets `PermitRootLogin no` or
  `forced-commands-only`.
- Under the settings that can apply to the account, the key is not listed in
  `RevokedKeys` (checked the way sshd checks it: as a KRL, or else as a plain
  list of keys), `PubkeyAcceptedAlgorithms` allows its type, and an RSA key has
  at least `RequiredRSASize` bits, 1024 by default. If the `RevokedKeys` file
  cannot be read, `ssh-key` is unavailable: sshd refuses every key login when
  it cannot read that file, and the node cannot check the key against it
  either.
- The entry itself carries no options: `command=`, `from=`, `restrict`,
  `principals=`, `cert-authority`, or any other option disqualifies it.

The node reads the configuration files itself, since `sshd -T`, which prints
the effective settings, does not work unprivileged. If any part of the
configuration cannot be read, `ssh-key` is unavailable on that node. Keys sshd
accepts some other way, such as an `AuthorizedKeysCommand` or SSH
certificates, do not count in v1. The sweep re-checks all of this, so removing
an entry, or a change that makes sshd refuse it, ends that access within 10
minutes.

The key exchange runs only when something needs its answer: when an `ssh-key`
proof arrives, or when the sweep re-checks a record that lists `ssh-key`. A
result less than 10 minutes old is reused, and nothing is probed while
`ssh-key` is off. OpenSSH's `PerSourcePenalties`, on by default, charges a
source 1 second for each connection that never tries to authenticate, and once
the charges reach 15 seconds sshd refuses that source for up to 10 minutes,
loopback included.

### Each direction on its own

Each side admits the other by its own credential, and the two can differ: the
responder can admit the initiator by `ssh-key` while the initiator admits the
responder by `tailnet`. Pairing stays reciprocal. An exchange commits only when
both sides have admitted each other; one-way pairing is an open question.

### Not holding anything up

All enabled credentials for a peer are checked concurrently, each with a
3-second deadline, and the first one that admits the peer wins. Signing a proof
has the same deadline, and a side signs only when the other side's
`credentials` hint asks for `ssh-key` or `owner-keys`. Any device that passes
the listener gate can ask, though. Asking makes the node sign, which may raise
an agent's approval prompt, and the proofs show that device the node's public
keys (see "Trust assumptions"). A source that is unavailable is skipped, never
waited on: no tailscaled, no usable key, an sshd that cannot be confirmed or
whose configuration cannot be read in full, or an owner key list that cannot
be fetched and has no usable cache. No source can delay a pairing by more than
its deadline. Results are cached per peer and re-checked by the sweep, and the
passcode path never waits on any of it.

### Recording which door was used

`trust_source` names the credential that admitted the peer when the record was
created or last re-admitted: `passcode`, `tailnet`, `ssh-key`, or `owner-keys`.
`ticket` never creates a record, so a renewal or a repair keeps the existing
`trust_source`. The sidecar's `credentials` list holds every credential that
admitted the peer by the time the record committed, starting with the one
`trust_source` names, each with its detail: the tailnet fields already in the
sidecar, or the key fingerprint (`SHA256:...`) for `ssh-key` and `owner-keys`,
plus the list URL for `owner-keys`. Status and `o node list` show it.

`o node autopair revoke-credential TYPE` is the switch for a door that turns
out to be weak. It adds TYPE to `disabled_credentials`, moves every record that
still holds another credential over to that one, and suspends every record
whose only admitting credential is TYPE. Removing TYPE from
`disabled_credentials` turns the type back on; a suspended record comes back
when a later exchange admits the peer again.

### Transport beyond the tailnet

The `ssh-key` credential brings its own channel. When a peer known to run
Ostadix cannot be reached on a tailnet pairing port, the initiator may open an
SSH session and run the same frames over the session's stdin and stdout, with
`o node autopair serve-stdio` as the far-side command. No new ports are opened.

```bash
ssh -F none -i KEY -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
    -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -a -o ForwardAgent=no -o ClearAllForwardings=yes \
    -o ConnectTimeout=3 HOST o node autopair serve-stdio
```

- **Who is dialed.** Only a peer already known to run Ostadix: one that sent a
  LAN discovery hint, or one this node holds a record for. HOST is the address
  that hint or record gives, and it is dialed only when `known_hosts` already
  has an entry for it, so the node never trusts a new host key on its own.
  Entries are often written under host names, so a lookup by bare address can
  miss; the transport then skips that peer, which fails safe. Hosts from the
  account's SSH config are not candidates, and neither is a tailnet device
  whose port 7341 is silent. `-F none` reads no SSH config, so no `ProxyJump`,
  `ProxyCommand`, or `HostName` mapping applies, the remote account has the
  local account's name, and the port is 22.
- **One key per attempt.** KEY is a path inside the node's state directory,
  where no `-cert.pub` file sits: ssh also loads `KEY-cert.pub`, even under
  `-F none`, and would offer that certificate as a second key. The path is a
  symlink to an unencrypted key file of the account, or a copy of the public
  half of a key the account's own agent holds. With `IdentitiesOnly` and a
  single `-i`, each attempt offers exactly that one key. The node reuses the
  key that last worked with a host and otherwise moves to the account's next
  usable key after each failed attempt. With no usable key, the transport is
  skipped.
- **At most one attempt per host per hour.** Neither an address nor a node ID
  is dialed again within an hour of the last attempt that used it, and a
  failure gets no fast retry: the next attempt waits the full hour.
- **No forwarded agent.** `-a`, `ForwardAgent=no`, and
  `ClearAllForwardings=yes` forward nothing to the far side. Whenever the node
  may not use the agent (see `ssh-key` under "Credentials"), its `ssh` child
  runs without `SSH_AUTH_SOCK`, so a forwarded agent never authenticates the
  session either.
- **A banner first.** `serve-stdio` begins by writing one fixed line,
  `ostadix.tailnet-pairing/v1 serve-stdio` and a newline, and only then the
  frames. The initiator discards at most 64 KiB of output before that line,
  such as text a shell startup file prints, and accepts only a line that
  matches it exactly, newline included. If no such line arrives within the
  10-second read timeout, the attempt fails with a message that says so, for
  example when `o` is not on the far side's PATH.

sshd has already authenticated the initiator's key, but the frames still carry
the SSHSIG proofs, so admission works the same on every transport. Over SSH the
`tailnet` credential applies only when both of these hold: the initiator dialed
a literal tailnet address, with `-F none` so that nothing could redirect the
connection, and called `whois` on that address; and the far side's client
address in `SSH_CONNECTION` passes rule 1 when the far side calls `whois` on
it. Tailscale SSH sets `SSH_CONNECTION` to the tailnet source address too, so
this holds whichever SSH server answers. When either condition fails, the
transcript's tailnet fields are empty strings, and each side has to admit the
other by `ssh-key`, `owner-keys`, or `ticket`.

`serve-stdio` takes the same per-peer locks as the node's listener, which are
therefore file locks under the state directory. It takes both once
`client-hello` names the peer, stable node ID first: under the stable node ID
when the `tailnet` credential applies, then under the Ostadix node ID. After it
commits it sends `SIGHUP` to the running node, if the node recorded that it
handles it (see "Commands"), so the node reloads its records and allowlist.

## Lifecycle

| DHCP | Auto-pairing |
|---|---|
| discover | follow the tailnet peer list, LAN discovery hints, and existing records for peers some enabled credential could admit |
| offer | the peer's tailnet pairing listener, or `serve-stdio` over SSH, answers with `server-hello`: its node ID, receipt key, and stable node ID |
| request | the initiator sends its identity bundle |
| acknowledge | each side verifies the other's transcript signature and admits it by a credential, then issues the other's client certificate |
| lease renewal | a `renew` exchange, admitted by `ticket` while `ticket` is on, reissues client certificates before expiry |
| release | a peer none of whose credentials still counts is suspended |

### Background worker

`o node start` runs an auto-pair worker inside the detached node whenever
`enabled` is true.

- If tailscaled is not reachable, the worker carries on with the other
  credentials and probes for tailscaled every 30 seconds, so a tailscaled that
  starts later brings the tailnet credential in without a restart.
  `o node autopair status` says which sources are unavailable.
- The worker reads the peer list, then follows tailnet changes through
  tailscaled's notification stream. Where that stream is unavailable it polls
  every 30 seconds. That 30 seconds is the discovery interval used below.
- **Who starts.** A node starts an exchange with an online peer that some
  enabled credential could admit when it has no usable record for that peer,
  or when renewal is due. When both sides could start, the side with the lower
  stable node ID starts at once and the other waits a 60-second grace period
  first. A reinstalled node, which has lost its records, therefore always
  starts within that grace period, even when its peer still holds an active
  record. For a peer reached only over SSH, the Ostadix node IDs stand in for
  the stable node IDs here and below.
- **One exchange per peer.** Each node holds one lock per peer, shared by both
  roles, the listener, and `serve-stdio`. It is keyed by the peer's stable node
  ID and by its Ostadix node ID, always taken in that order: the listener takes
  the stable node ID before `server-hello` and the node ID once `client-hello`
  arrives, and `serve-stdio` takes both when `client-hello` arrives, the node
  ID alone for a peer off the tailnet. Taking a lock never waits: a lock
  another exchange holds means `busy`, apart from the hand-over that follows.
  If a node is initiating toward a peer and an inbound exchange from that same
  peer arrives, the exchange started by the lower stable node ID continues.
  The lower side refuses the inbound attempt with `busy`; the higher side
  abandons its own outbound attempt and serves the inbound one. The losing
  attempt is refused before any certificate is issued, so it leaves nothing
  behind.
- **Keys ready in advance.** Each node keeps one per-peer client key
  generated in the background, so no exchange waits on RSA-3072 key generation
  inside a 10-second read timeout.
- **Backoff.** Failures back off per peer, exponentially with jitter, capped at
  10 minutes. A peer's backoff resets only when that peer's own entry changes:
  its addresses, online state, owner, tags, or stable node ID. A peer with no
  listener on the tailnet pairing port is remembered as `no listener` and
  retried at the cap or when its entry changes, so a device that does not run
  Ostadix costs one connection attempt every 10 minutes. SSH attempts follow
  the slower limit under "Transport beyond the tailnet".
- On the tailnet the worker dials only addresses that satisfy rule 1, and only
  on port 7341. It falls back to the SSH transport under "Transport beyond the
  tailnet" only for a peer already known to run Ostadix, which a tailnet
  device whose port 7341 is silent is not.

### Tailnet pairing listener

- One fixed port, 7341, bound only on the node's own tailnet addresses (IPv4
  and IPv6). It never binds the wildcard address and never falls back to 7340.
  The node service, bootstrap, and discovery ports are 7337 to 7339, and
  `o node pair` binds `0.0.0.0:7340` by default. On Linux, a listener holding a
  specific address on 7340 would make that wildcard bind fail with "address in
  use".
- The listener rebinds when the node's tailnet addresses change.
- Before reading any frame, it calls `whois` on the remote address and applies
  rules 1 and 2 and `blocked_nodes`. A connection that fails is closed without
  a protocol response. Rules 3 to 5 and every other credential are evaluated
  once the initiator's bundle arrives.
- It rate-limits each remote node and takes the per-peer lock, under the
  peer's stable node ID, before sending `server-hello`.

## Protocol: `ostadix.tailnet-pairing/v1`

Suite: `tailnet-whois+sha256+ed25519`.

The channel is a TCP connection between two tailnet addresses, or an SSH
session (see "Transport beyond the tailnet"). WireGuard or SSH already
authenticates and encrypts it, so no passcode-derived key is needed. The
protocol binds the exchange to both Ostadix identities and, on the tailnet, to
both attested tailnet identities.

**Framing** follows passcode pairing: a 4-byte big-endian length, then one
JSON object of at most `MAX_LAN_PAIRING_FRAME_BYTES` (512 KiB), tagged by a
`message` field with kebab-case names, the way `PairingFrameV1` is tagged.
`write_frame` and `read_frame` in `pairing.rs` accept only `PairingFrameV1`
today, so they need to become generic over the frame type. Each read times out
after 10 seconds. The whole exchange has a 60-second deadline, which is new
code: `DEFAULT_LAN_PAIRING_TIMEOUT` is declared in `pairing.rs` but not used,
and passcode pairing sets only per-read and per-write timeouts. Nonces are 32
random bytes, hex-encoded. Over SSH, the banner line `serve-stdio` writes comes
before the first frame.

Either side may send `{"message": "abort", "reason": "..."}` and close at any
point before it commits. Reason codes: `busy`, `policy`, `attestation`,
`stable-id-mismatch`, `own-identity`, `conflict`, `old-node-listed`,
`known-passcode`, `bad-bundle`, `bad-signature`, `bad-certificate`,
`timeout`. They appear in `o node autopair status`.

### Frames

The values below are placeholders that show shape only.

1. **`server-hello`**, responder to initiator, sent as soon as the connection
   passes the listener gate, or right after the banner line `serve-stdio`
   writes first. It tells the initiator who answered before any bundle is
   exchanged.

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
     "record": "none",
     "credentials": ["tailnet", "ssh-key"]
   }
   ```

   `record` covers tailnet records only: it is `tailnet` when the responder
   holds a tailnet record for the initiator's stable node ID, otherwise `none`,
   and it is always `none` over SSH. `credentials`, here and in `client-hello`,
   lists the credentials by which the sender could admit the other side, so it
   tells the other side which proofs to send. It is a hint, not part of the
   transcript; admission rests only on what verifies. Whenever the tailnet
   fields are set, the initiator checks that `initiator_tailnet_node` is its
   own stable node ID and that `responder_tailnet_node` matches its own `whois`
   of the address it dialed. On every transport it checks that the responder's
   node ID and receipt key are not its own. It then chooses `pair` or `renew`
   under "Retries, renewal, and known peers".

2. **`client-hello`**, initiator to responder.

   ```json
   {
     "message": "client-hello",
     "mode": "pair",
     "credentials": ["tailnet", "ssh-key"],
     "initiator_nonce": "<64 hex digits>",
     "initiator_tailnet_node": "<initiator stable node ID>",
     "responder_tailnet_node": "<responder stable node ID as the initiator's whois returned>",
     "bundle": { "node_id": "...", "server_name": "...", "service_port": 7337,
                 "supports_v2": true, "server_ca_pem": "...",
                 "client_issuer_ca_pem": "...", "client_csr_pem": "...",
                 "node_receipt_public_key": "..." }
   }
   ```

   `mode` is `pair` or `renew`. Whenever the tailnet fields are set, the
   responder checks that `initiator_tailnet_node` matches its `whois` result
   and that `responder_tailnet_node` is its own. On every transport it checks
   that the bundle passes `PairingPublicIdentityV1::validate`, and that the
   bundle's node ID, receipt key, server CA, and client-issuer CA each differ
   from its own. It then
   applies "Identity changes" and "Retries, renewal, and known peers". If no
   enabled credential can still admit the initiator, judging by the gate and
   the bundle, the responder aborts with `policy`.

3. **`server-bundle`**, responder to initiator: the responder's bundle and its
   signature over the transcript.

   ```json
   { "message": "server-bundle", "bundle": { "...": "..." }, "signature": "<hex>",
     "credential_proofs": [ { "...": "..." } ] }
   ```

   The initiator validates the bundle, checks that its node ID and receipt key
   equal those in `server-hello` and differ from its own, applies the same
   record rules, verifies the signature with the bundle's receipt key, and
   admits the responder by at least one credential. Only then does it issue a
   client certificate for the responder's CSR.

4. **`client-finish`**, initiator to responder: the initiator's signature and
   the certificate it issued.

   ```json
   { "message": "client-finish", "signature": "<hex>", "issued_certificate_pem": "...",
     "credential_proofs": [ { "...": "..." } ] }
   ```

   The responder verifies the signature, admits the initiator by at least one
   credential, and checks that the certificate chains to the initiator's
   client-issuer CA and carries the public key of its own CSR. It then issues
   the initiator's certificate, commits (stores the record, the sidecar, and
   the issued leaf's hash), and only then sends:

5. **`server-finish`**, responder to initiator.

   ```json
   { "message": "server-finish", "issued_certificate_pem": "..." }
   ```

   The initiator checks the certificate the same way and commits.

`credential_proofs` is optional in `server-bundle` and `client-finish`, and a
side sends it only when the other side's `credentials` hint names `ssh-key` or
`owner-keys`. Each item carries one SSHSIG proof over the transcript, made
under the sender's role namespace:

```json
{ "credential": "ssh-key",
  "public_key": "<OpenSSH public key line>",
  "signature": "<armored SSHSIG>" }
```

`credential` is `ssh-key` or `owner-keys`. `tailnet` needs no proof item,
because `whois` is the proof, and `ticket` uses the receipt-key signatures the
frames already carry. Proofs sit outside the transcript, so stripping them can
only cause a refusal.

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
`hosted_remote/v2/crypto.rs` uses for journal signatures. The labels differ by
role and follow the repository's NUL-terminated style:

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
  side's receipt-key signature, admitted the other side by at least one
  credential, and finished its record checks.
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

- **Same pins on an active record** (a retry after a half-finished exchange, a
  renewal, or a repair after one side lost its copy): the side that holds the
  record admits the peer by `ticket`, provided the peer's client-issuer CA is
  the one that issued the client certificate stored in the record, and the
  exchange commits through `replace_paired_lan_peer`. A side that holds no
  record has to admit the peer by another credential.
- **Renewal.** Client certificates are valid for 397 days. Within 30 days of
  expiry, the worker runs a `renew` exchange for every kind of record, passcode
  records included. `renew` requires the pins on both sides to equal the
  recorded pins and each side's client-issuer CA to be unchanged; both sides
  admit each other by `ticket`; it uses fresh per-peer client keys and CSRs;
  and `trust_source` stays as it was. The allowlist keeps the previous leaf,
  meaning the leaf the peer last presented before the renewal, until the peer
  first presents the new one or until the previous one expires. With `ticket`
  off (see "Credentials"), every exchange, renewals included, needs each side
  to admit the other by another credential, as before this extension, so a
  record that nothing else admits ends when its certificates expire, after 397
  days at most. A peer whose renewal is due but that nothing else admits is
  remembered as `needs-passcode` rather than retried every 10 minutes for the
  last 30 days. Status shows it until the record or the peer's entry changes,
  and the pair renews by pairing again with the passcode.
- **Retries of a pending pairing** may reuse the same per-peer client key,
  which avoids generating a new RSA-3072 key on every attempt.
- **Both sides already hold a passcode record with the same pins** and no
  renewal is due: there is nothing to do. Whichever side finds the record sends
  `abort` with reason `known-passcode`, both sides remember the peer as
  `known-passcode`, and neither tries again until that record changes or
  renewal falls due. No new pairing is ever made over an existing passcode
  record, and the record keeps `trust_source = passcode`.
- **Conflicts** abort with reason `conflict`. The worker records the conflict
  for that peer and does not retry until the peer's entry or the record
  changes, so a conflict never loops.
- **A passcode pair that lost its copy on one side** is repaired automatically
  when `ticket` is on and that side can admit the peer by some credential. The
  side that kept its copy admits by `ticket` and keeps
  `trust_source = passcode`; the other side records the credential it used.
  Otherwise the pair is repaired with passcode pairing, using `--replace` on
  both sides as ZERO_CONFIG_LAN.md describes. To move a passcode pair to
  another credential instead, forget it on both sides with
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
  "credentials": [
    { "type": "tailnet" },
    { "type": "ssh-key", "fingerprint": "SHA256:<43 base64 characters>" }
  ],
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

- `trust_source` is `passcode`, `tailnet`, `ssh-key`, or `owner-keys`: the
  credential that admitted the peer when the record was created or last
  re-admitted (see "Recording which door was used"). `credentials` lists every
  credential that admitted the peer, starting with the one `trust_source`
  names. A `tailnet` entry takes its detail from the `tailnet_*` fields, which
  are present only when such an entry is; an `ssh-key` entry carries the key
  fingerprint, and an `owner-keys` entry the fingerprint and the list URL.
  `security_mode` in `peer.json` keeps describing the transport. Every
  auto-paired record uses `paired-public-key`, the same value passcode records
  use, because the transport result is identical.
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

`o node list` shows each peer's node ID, trust source, credentials, and state,
plus the tailnet machine name and stable node ID when a `tailnet` credential is
recorded.

## Staying correct over time

- **Records that rely on `tailnet` alone are usable only over the tailnet.**
  For them the resolver offers only the peer's own tailnet addresses and
  ignores UDP discovery results. An inbound connection presenting such a
  record's leaf must come from one of that peer's own tailnet addresses, or it
  is refused, so every use of such a record passes through `whois`. Records
  that also hold `ssh-key`, `owner-keys`, or `passcode` are usable on any path
  the resolver finds, since mutual TLS pins the identity.
- **Every inbound connection** presenting the leaf of a record that relies on
  `tailnet` alone must `whois` to the recorded stable node ID, and the peer
  must still pass policy. A definite mismatch (a different node, owner, tags,
  or sharing) is refused and suspends the record. A `whois` error or timeout is
  refused without suspending.
- **tailscaled unreachable.** Records that rely on `tailnet` alone become
  `unattested`: refused inbound and skipped outbound, but not suspended. They
  return to `active` when attestation works again. Since these records only use
  tailnet paths, nothing that worked is lost.
- **A sweep** runs every 10 minutes and whenever a peer's entry changes. It
  re-checks each record's recorded credentials locally: `tailnet` through
  `whois` and the policy, `ssh-key` against the entries sshd honors (see
  "Entries sshd honors"), `owner-keys` against the cached lists, and
  `passcode`, which holds while the record exists. Keys whose fingerprints are
  in `blocked_nodes` are dropped from every record. If the credential
  `trust_source` names no longer counts but another recorded one does, the
  record stays active, `trust_source` switches to that one, and the event is
  logged. If none counts, the record becomes `unattested` while any recorded
  credential's source is only unavailable, since that credential could count
  again once the source can be read, and it is suspended only when every
  recorded credential is definitively gone: removed, refused, blocked, or
  switched off. A suspended record returns to
  active when a later exchange admits the peer by any credential: the doorman
  checks again. A record whose tailnet node has been absent for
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
between. That sweep looks only at records bound to a tailnet stable node ID;
records that are not are never merged, even when they list the same key.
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

**Records not bound to a tailnet stable node ID**, such as those admitted by
`ssh-key` or `owner-keys` off the tailnet, are keyed by Ostadix node ID only.
A node ID with no record makes a new record, even when its key already
admitted another one, so two machines that share a key keep separate records.
The same node ID with different pins is a conflict, handled like the last row
of the table: abort with `conflict`, and the existing record is suspended as
`node-id-claimed` until a person runs `forget` or `block`. With equal pins the
exchange is a `ticket`, whatever key comes with it. These records are never
replaced automatically, so a machine reinstalled off the tailnet pairs as a
new node, and its old record stays until `o node autopair forget` removes it.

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
- `block ID` adds ID to `blocked_nodes`, with the effect described under
  "Options". ID is an Ostadix node ID, a tailnet stable node ID, or a key
  fingerprint (`SHA256:...`). A node ID or stable node ID also forgets the
  record it names, and blocking the node ID of a record bound to a tailnet node
  adds that stable node ID too. A key fingerprint forgets nothing; the next
  sweep drops the key from every record. `unblock ID` removes the entry.
- `revoke-credential TYPE` turns one credential type off and suspends the
  records that only it admitted (see "Recording which door was used").
- `serve-stdio` is the responder over an SSH session's stdin and stdout. The
  initiator starts it on the far side; it is not meant to be typed.

The node handles only `SIGINT` and `SIGTERM` today, so `SIGHUP` and `SIGUSR1`
are new, and their default action ends the process. A node that handles them
records so at start in a small file of its own beside the pid file, holding
its PID and launch token. The pid file itself cannot carry that record:
`read_detached_pid` (`o-node.rs`, near line 1950) refuses a third line, so an
older binary after a rollback could no longer stop, restart, start, or report
status. `on`, `off`, `now`, and `serve-stdio` send a signal only when that
file's PID and launch token both match the live pid file and the identity
check `o node stop` already makes passes. Otherwise the commands say that the
change applies after `o node restart`, and `serve-stdio` writes the same to
the event log, where status shows it. Where signals are unavailable, changes
also apply at `o node restart`.

```bash
o node start                    # unchanged; also runs the auto-pair worker
o node list                     # adds trust source, state, tailnet name, and stable node ID
o node autopair status          # tailscaled reachability, policy in force, per-peer state, event log
o node autopair off             # stop auto-pairing on this node; existing records stay
o node autopair on
o node autopair now             # run one discovery pass now
o node autopair forget NODE_ID  # remove the record; re-pairs if the peer still passes policy
o node autopair block ID        # refuse a node ID or stable node ID, or stop counting a key
o node autopair unblock ID
o node autopair revoke-credential TYPE  # stop accepting one credential type; suspend records only it admitted
o node autopair serve-stdio     # far-side responder for the SSH transport; started by the initiator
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
node-e          <node ID>        ssh-key   active (SHA256:<fingerprint>)
```

## Failure behavior

Auto-pairing fails closed and never blocks the passcode path.

- **tailscaled absent or unreachable:** the worker probes every 30 seconds and
  carries on with the other credentials; records that rely on `tailnet` alone
  are `unattested`, and status says why.
- **Any other unavailable credential source:** skipped within its 3-second
  deadline; status names the source, such as an sshd configuration, service
  definition, or `RevokedKeys` file that cannot be read, a port where no
  server presents this machine's host key, or an sshd that listens only on
  tailnet addresses.
- **SSH transport:** a host not known to run Ostadix, or whose key is not
  already in `known_hosts`, is never dialed. A failed attempt, authentication
  included, waits the full hour before that host is tried again, and a far side
  that never prints the `serve-stdio` banner is reported as such.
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
  `trust_capability`, anyone who can edit the tailnet policy file; through
  `ssh-key`, anyone who can add a key to the `authorized_keys` of the account
  the node runs as in a way sshd honors, which already means a shell there;
  with `owner_key_urls`, anyone who controls the code host accounts those lists
  belong to.
- **The account's SSH keys** sign `ssh-key` proofs, so whoever can read them
  can present this node's credential to any peer that accepts those keys, just
  as they could already log in to those peers. A forwarded agent that the node
  can recognize never signs, so a person who logs in here with agent
  forwarding does not lend the node their keys. The node cannot see past a
  relay that re-exports a forwarded agent under a socket of its own; VS Code
  Dev Containers, for example, forward the local agent automatically. Such an
  agent can sign, so this guarantee covers only forwarders the node can see. A
  node that runs inside a container is safer started without `SSH_AUTH_SOCK`
  in its environment.
- **Every tailnet device that is not blocked** reaches the frame parser and
  receives `server-hello`, with this node's Ostadix node ID, receipt public
  key, stable node ID, and credential hint, because the listener checks only
  rules 1 and 2 and `blocked_nodes` before the first frame. It can also ask for
  key proofs, which makes the node sign, possibly raising an agent's approval
  prompt, and shows it the node's public keys.
- **Blocking goes by identifier.** Ostadix node IDs are chosen by the nodes
  themselves, so a blocked machine that reinstalls comes back under a new node
  ID. A blocked stable node ID lasts until the device joins the tailnet again
  as a new node, and a blocked key fingerprint only stops that key from
  counting. To keep a machine out for good, remove what admits it: its
  `authorized_keys` entry, its key in an owner list, or its place in the
  owner's tailnet.
- **Firewalls cannot be seen without root.** The node cannot tell whether a
  host firewall keeps remote key holders away from sshd, so where one does,
  `ssh-key` counts an entry whose holder could not actually log in. List
  `ssh-key` in `disabled_credentials` on such a machine.
- **Expiry no longer ends a pairing on its own.** While `ticket` is on, every
  active record renews by `ticket` as long as both sides keep it, so a pairing
  its owner has forgotten about lasts until `forget`, `block`,
  `revoke-credential`, or a suspension ends it. Turning `ticket` off, for
  example with `ticket_renewal = false`, keeps the 397-day backstop.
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
- New workspace crate `crates/olink-drmn`, kept in this repository as its own
  crate and built into `o-node` behind a cargo feature of the same name. It
  depends on `ostadix-api` and holds the rest of olink DRMN:
  - the tailscaled client (status, `whois`, notification stream), using the
    local API socket where one exists and the `tailscale` CLI otherwise;
    policy evaluation; and the attestation type;
  - the credentials: concurrent evaluation with deadlines, the
    `authorized_keys`, sshd configuration, and service definition checks, the
    host key probe, SSHSIG signing and verification through `ssh-keygen -Y` or
    a Rust SSHSIG implementation, and the owner key cache;
  - the frames, the transcript, the role labels, and
    `DEFAULT_TAILNET_PAIRING_PORT = 7341`;
  - the worker and its listener;
  - the SSH transport: the initiator's `ssh` child and `serve-stdio`.

  `ostadix-api` makes public what the crate needs: `signing_preimage`
  (crate-internal today, `canonical_cbor.rs` near line 457), the generic frame
  read and write from `pairing.rs`, and a store call that writes a record
  together with its sidecar. Certificate signing reaches the crate as a
  callback, the way `accept_pairing_once` already takes `SignPeerCsr`.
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
  per-connection check for records that rely on `tailnet` alone. It reaches
  `whois` through a trait that `olink-drmn` implements, so `ostadix-api` never
  depends on the new crate. The sidecar format (in `lan.rs`), the allowlist
  (in `tls.rs`), and this check stay in `ostadix-api`.
- `src/bin/o-node.rs`: starting the `olink-drmn` worker when the feature is
  built in, the `autopair` subcommands (which call into the crate, and without
  the feature say that it is not built in), the `SIGHUP` and `SIGUSR1` handling
  and the file beside the pid file that records it, the allowlist epoch, and
  passcode pairing writing the sidecar from `verify_and_store_pairing`.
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
  Auto-paired records bound to a tailnet stable node ID can now be replaced or
  moved under the bounded rules in "Identity changes".
- Lines 135 to 137: renewal, or recovery when state persisted on one machine,
  "requires a fresh offer with explicit replacement enabled on both sides".
  While `ticket` is on, every record, passcode records included, now renews by
  `ticket`, and a copy one side lost is repaired automatically whenever that
  side can admit the peer by some credential.
- Lines 149 to 157: the resolver pipeline uses UDP discovery and the
  remembered last endpoint, and selects "the requested, remembered, or
  deterministic" node. For records that rely on `tailnet` alone it now uses
  only the peer's tailnet addresses, it skips records that are not active, and
  it never picks a deterministic first node.
- Lines 196 to 199: spoofed advertisements "cannot replace the stored identity
  pins". Auto-paired records bound to a tailnet stable node ID can now be
  replaced automatically under the bounded rules in "Identity changes".
- Lines 211 to 215: "There is no leaf allowlist, unpair operation, or
  revocation mechanism". The allowlist, `forget`, `block`, and suspension now
  exist, with the pre-epoch exception.
- Lines 220 to 222: pairing "does not create a persistent background
  connection, replicated membership service". The auto-pair worker now runs in
  the background, although it still opens connections only to pair. Those
  include SSH sessions to peers already known to run Ostadix, at most one
  attempt per host per hour.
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
- Two nodes on one LAN and off the tailnet, each holding the other's key in an
  `authorized_keys` entry its sshd honors, find each other through LAN
  discovery hints and pair over the SSH transport, admitted by `ssh-key` both
  ways.
- A pairing in which one side admits by `ssh-key` and the other by `tailnet`
  commits, and each record names the credential its own side used.
- With `ticket` on, a passcode record renews by `ticket` without the passcode;
  the pins and `trust_source = passcode` stay.
- When the credential a record names stops counting, the sweep moves the record
  to another recorded credential that still counts and logs the change.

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
- A record that relies on `tailnet` alone, used over the LAN: refused.
- A certificate from an aborted exchange: refused.
- A certificate of a suspended or forgotten peer: refused by the allowlist.
- The shared LAN-open leaf without `--lan-open`: refused.
- A passcode offer left open while the worker runs: never consumed.
- A command that has to pick a node without `--node`, with two usable peers
  and no preference: stops and lists the candidates.
- An `authorized_keys` entry with any option: not an `ssh-key` credential.
- An `authorized_keys` entry sshd would refuse: sshd listening only on
  loopback, decided without a key exchange; a group-writable `~/.ssh`; a file `AuthorizedKeysFile` does not
  name; a `Match` block that gives the account `ForceCommand`; a key listed in
  `RevokedKeys`, of a type `PubkeyAcceptedAlgorithms` excludes, or an RSA key
  below `RequiredRSASize`. None of these is an `ssh-key` credential.
- `ssh-key` unavailable: an sshd configuration, service definition, or
  `RevokedKeys` file that cannot be read; a service definition that disagrees
  with the running sshd's process title; a server on the port whose host key
  matches no configured `HostKey`, such as Gitea or Forgejo, Dropbear, or
  OpenSSH in a container; sshd listening only on tailnet addresses, which the
  node never probes; no key exchange at all. A process title of an
  unrecognized shape only skips the cross-check.
- The host key probe: only when an `ssh-key` proof arrives or the sweep
  re-checks a record that lists `ssh-key`, at most once in 10 minutes, and
  never while `ssh-key` is off, so `PerSourcePenalties` never refuses the node.
- A forwarded agent, in `serve-stdio`, in a node started inside an SSH
  session, or reached through a fixed symlink or a service's imported
  environment, from sshd, `sshd-session`, dropbear, or tailscaled: never signs
  a proof and never authenticates an SSH attempt. Neither does an agent whose
  listener the node cannot identify: one reported as PID 0 from outside the
  node's PID namespace, such as an agent socket mounted into a container, one
  whose process exists but whose name cannot be read, or one hidden by
  `hidepid`. An agent started with `eval $(ssh-agent)`, whose listening process
  has exited (`ESRCH`), is used.
- An SSH session through `ProxyJump`, `ProxyCommand`, or a `HostName` mapping:
  never yields the `tailnet` credential.
- No SSH attempt to a host not known to run Ostadix; exactly one key offer per
  attempt; at most one attempt per host per hour, the first retry included.
- Two machines that share one key: separate records, and neither replaces the
  other.
- A `ticket` from a peer whose client-issuer CA differs from the recorded one:
  refused.
- With `ticket` off through either switch, a record that nothing else admits:
  not renewed, and the peer is marked `needs-passcode` instead of being
  retried.
- A blocked stable node ID: closed at the listener gate. A blocked node ID:
  `policy`, even when another credential would admit the peer. A blocked key
  fingerprint: its proofs are ignored, the exchange goes on, and the sweep
  suspends a record that has no other credential.
- `on`, `off`, `now`, or `serve-stdio` against a node that did not record that
  it handles signals, or whose record does not match the live pid file and the
  identity check: no signal is sent, and a restart message is shown or logged
  instead. After a rollback, the older binary still reads the pid file.
- More than 64 KiB of output before the banner, or a line that only resembles
  it: the SSH attempt fails and says why.
- A host key in `known_hosts` and no other credential: refused.
- An SSHSIG proof made under the other role's namespace: refused.
- An `owner-keys` proof while `owner-keys` is disabled: refused.
- A suspended record offered as a `ticket`: refused.
- An unavailable credential source: never delays a pairing beyond 3 seconds.
- `revoke-credential TYPE`: suspends exactly the records whose only credential
  is TYPE, and none for `ticket`.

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
- Introductions: a peer that can already run code here could vouch for another
  node. That adds nothing only if work it places can already rewrite this
  node's trust store, so it depends on whether placed work is sandboxed.
- One-way pairing: a credential that holds in one direction only could pair in
  that direction alone. Pairing is reciprocal today.
- Tailscale SSH policy could count as existing power, if tailscaled can answer
  whether a peer may open a non-check SSH session as this account.
- Renewing by `ticket` needs a transport. A pair that meets only on a LAN, with
  no tailnet and no SSH, could renew over its existing mutual-TLS service
  connection.
- The SSH transport reads no SSH config, so it reaches only an account with
  the local account's name, on port 22. A LAN discovery hint or a record could
  carry an account name and port later.
- Agents that confirm each use, such as keys added with `ssh-add -c` and some
  desktop agents, still ask for approval when a peer asks for a key proof. The
  agent protocol does not say which keys will ask, so the node cannot skip
  them.
