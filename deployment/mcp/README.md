# Ostadix MCP over a URL

The same native `ostadix-mcp` binary supports local stdio clients and remote
**MCP Streamable HTTP** clients. Its connector URL is:

```text
https://mcp.example.com/mcp
```

This exposes the existing Ostadix tools, resources and session state through
HTTP. The host still runs the Ostadix runtime and its installed language
backends. A chatbot must support remote MCP to use this URL; merely accepting a
web link is insufficient. The server does not implement the older two-endpoint
HTTP+SSE transport or a chatbot-specific REST API.

For authenticated chat apps, enable native OAuth below and follow the
[client connection guide](CLIENTS.md) for ChatGPT, Claude, Cursor, VS Code,
Codex, Gemini, Grok and Perplexity. Static bearer headers remain available to
clients that support them.

## Host requirements and reproducibility

- Linux and macOS: Bash, Git, Python 3.10+, a native C linker and Rust through
  `rustup`. The checked-in `rust-toolchain.toml` selects the Rust version; the
  root and MCP crate each have their own `Cargo.lock`.
- Windows: run these commands in **WSL2 with Linux dependencies**, including the
  reverse proxy or a proxy that can reach WSL. This workflow does not qualify
  native Windows execution of the Unix process/job tools.
- Other Unix systems may run the core project, but this deployment script is
  currently limited to Linux/macOS. Cross-compilation and every CPU/OS pairing
  have not been qualified by this connector change.
- Optional language tools remain host dependencies. A working MCP endpoint
  does not prove that every backend, compiler SDK, kernel harness or VM exists.
  Query `o_env`, `o_doctor` and `o_runtimes` through the connector.

Keep the server, native runtime binaries, scripts and `backends/` from the same
checkout. Builds use the explicit `cargo +VERSION` toolchain selector,
`--locked` and checkout-local target directories.
For exact source reproducibility, retain the Git commit ID printed by
`git rev-parse HEAD`. Lockfiles pin Rust packages; host libraries, optional
backends, linkers and build paths still affect the resulting binary. These
instructions establish repeatable source builds, not bit-for-bit binaries
across operating systems.

## Build and test

From a fresh checkout:

```bash
git clone https://github.com/lostadi/OSTADIX.git
cd OSTADIX
bash scripts/setup_ostadix_mcp_http.sh --with-runtime
```

`--with-runtime` first runs the project's canonical `setup.sh -y --minimal`
workflow, then builds and checks the HTTP server. This option can install
system dependencies and native command aliases. No public listener, service,
credential, DNS record or scheduled update is created automatically.

On a prepared host, build the hosted Rust runtime and MCP wholly inside the
checkout without running package installers:

```bash
bash scripts/setup_ostadix_mcp_http.sh --build-runtime
```

When durable disk space is limited, place Cargo's intermediate files on another
filesystem, including a sufficiently large temporary filesystem:

```bash
OSTADIX_MCP_BUILD_CACHE=/tmp/ostadix-mcp-build \
  bash scripts/setup_ostadix_mcp_http.sh --build-runtime
```

The cache path must be absolute. Builds use its `runtime/` and `mcp/` target
directories, then atomically copy only the 14 declared runtime binaries and
the MCP binary into the normal checkout targets before creating aliases and
running the smoke. The installed release contains ordinary executable files
and continues running if the cache disappears after reboot. A later build
recreates the cache. Set the same variable in the updater's environment to use
this layout for managed releases. This option requires preinstalled build
dependencies and cannot be combined with `--with-runtime`; the canonical setup
workflow retains its own build directories. Allow enough temporary space for
compilation and durable space for the installed binaries and retained releases.

This builds the same native Rust command set as minimal setup, including `O`,
`o`, `olangc`, `ocorec`, `o-link`, `octl`, native node commands and the MCP
server. The C17 edition, Python reference edition setup and additional backend
packages belong to the full `setup.sh` workflow. A missing dependency makes
the build fail rather than silently installing it during an update.

If same-checkout runtime binaries already exist, the default command rebuilds
only MCP:

```bash
bash scripts/setup_ostadix_mcp_http.sh
bash scripts/setup_ostadix_mcp_http.sh --verify-only
```

The HTTP smoke launches a temporary loopback server and verifies actual MCP
requests, including the native O smoke. It does not deploy the service. Use
`--skip-smoke` only when deliberately producing an unverified build. The
script's `--help` describes all options, and it resolves its own repository
location even when launched from another working directory.

## Launch an authenticated local endpoint

Generate a secret outside the repository once. Keep this file when upgrading:

```bash
mkdir -p "$HOME/.config/ostadix-mcp"
(umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(48))' \
  > "$HOME/.config/ostadix-mcp/token")
```

From the checkout root:

```bash
export O_LANG_ROOT="$PWD"
export O_BACKENDS_DIR="$PWD/backends"
export PATH="$PWD/target/release:$HOME/.cargo/bin:$PATH"
mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp \
  --transport http \
  --bind 127.0.0.1:8787 \
  --token-file "$HOME/.config/ostadix-mcp/token"
```

The endpoint is `http://127.0.0.1:8787/mcp`. HTTP authentication is required by
default: either supply a token file or set `OSTADIX_MCP_BEARER_TOKEN` in the
service environment. The token must contain at least 32 characters. A token
file avoids putting the credential in command-line arguments or shell history.
The default invocation without `--transport http` still uses stdio.

The process exposes a small unauthenticated liveness endpoint, which does not
list tools or run O programs:

```bash
curl --fail http://127.0.0.1:8787/healthz
```

For an explicitly unauthenticated local development session, replace
`--token-file ...` with `--allow-unauthenticated`. All clients authorized to
this endpoint receive the existing host execution tools and filesystem access
of the service account. Use a dedicated account or VM when that is the desired
execution boundary; this transport is not a per-user sandbox or a read-only
search connector.

The server is stateful. Clients must preserve the returned `Mcp-Session-Id`
and send the negotiated `MCP-Protocol-Version` on subsequent requests. Use one
server process behind the proxy; multiple replicas require session affinity.
Session inactivity expiry defaults to disabled. Set a positive
`--session-timeout-secs` to enable it. Authenticated jobs survive session
expiry or DELETE under the same OAuth grant or owner bearer token. Separate
grants isolate jobs. Unauthenticated sessions retain session-local jobs only.
Use `o_job_cancel` to end an authenticated job explicitly.
Restarting a process ends its MCP sessions and managed jobs, so clients must
reconnect after an upgrade. Do not automatically repeat a tool call whose
completion is unknown.

## Give remote chat clients an HTTPS URL

Choose a DNS name pointing to the machine, install a TLS reverse proxy, and
allow it to listen on ports 80/443. [Caddy can provision HTTPS certificates
from the configured hostname](https://caddyserver.com/docs/quick-starts/reverse-proxy).
No particular hosting provider is required: this can be your own server,
reachable workstation, VM or another host you control.

Copy [Caddyfile](Caddyfile), replace `mcp.example.com` with your hostname, and
run it using your Caddy installation's service. Keep the native listener on
`127.0.0.1:8787` and add the public authority to its arguments:

```bash
mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp \
  --transport http --bind 127.0.0.1:8787 \
  --token-file "$HOME/.config/ostadix-mcp/token" \
  --allowed-host mcp.example.com
```

For a nonstandard external port, allow the full authority, such as
`mcp.example.com:8443`. Add repeated `--allowed-host` flags for additional
names. If a browser-based client sends `Origin`, add its exact approved origin
using `--allowed-origin https://client.example.com`. An origin has a scheme and
authority, with no URL path. Host validation and Origin validation are
independent.

The proxy must preserve `Authorization`, `Host`, `Mcp-Session-Id` and
`MCP-Protocol-Version`; it must support streaming responses and the MCP POST,
GET and DELETE methods. The checked-in [Caddy reverse proxy
configuration](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
uses default header forwarding and immediate flushing. Do not add response
caching or an interactive browser login redirect in front of `/mcp`.

### Enable native OAuth for chat apps

Add an exact public MCP URL and a persistent OAuth state directory to the
server invocation. Keep that directory outside managed release trees:

```bash
mkdir -p "$HOME/.local/share/ostadix-mcp/oauth"
chmod 700 "$HOME/.local/share/ostadix-mcp/oauth"
mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp \
  --transport http --bind 127.0.0.1:8787 \
  --token-file "$HOME/.config/ostadix-mcp/token" \
  --allowed-host mcp.example.com \
  --oauth-public-url https://mcp.example.com/mcp \
  --oauth-state-dir "$HOME/.local/share/ostadix-mcp/oauth"
```

Use the same arguments in the installed service. For Lee's website, replace
the hostname with `leeostadi.com`, including in `--allowed-host`. Repeat
`--oauth-public-url` for each deliberately supported public URL; each exact
URL has its own resource identity and issuer. Do not silently redirect clients
between public authorities during authorization.

OAuth uses authorization code with S256 PKCE, Dynamic Client Registration,
issuer-bound authorization responses (RFC 9207), and rotating refresh tokens.
The approval page asks for the existing owner token on this server's own
HTTPS origin. Enter that token only on the approval page, not in a chatbot
message or URL. OAuth grants access to the same host tools as bearer mode;
it does not create per-user operating-system isolation. This implementation
uses DCR rather than advertising CIMD.

Rotating the owner bearer token does not revoke existing OAuth grants. Clients
can revoke their grants through `/mcp/oauth/revoke`. Keep the private OAuth
state directory backed up and outside release trees. Removing a configured
public URL while it still has stored clients requires a deliberate state
migration; the server rejects that inconsistent configuration.

When rolling back the first OAuth-enabled deployment to an older binary that
lacks these options, remove its OAuth service arguments before restarting the
old release. Preserve the OAuth state for a later upgrade. Subsequent releases
that support OAuth can reuse the same state.

For `https://mcp.example.com/mcp`, public discovery must return JSON at:

```text
https://mcp.example.com/.well-known/oauth-protected-resource/mcp
https://mcp.example.com/.well-known/oauth-protected-resource
https://mcp.example.com/.well-known/oauth-authorization-server/mcp/oauth
https://mcp.example.com/.well-known/oauth-authorization-server
```

The resource is exactly `https://mcp.example.com/mcp`; its issuer is
`https://mcp.example.com/mcp/oauth`. Authorization, token, registration and
revocation endpoints are `/mcp/oauth/authorize`, `/mcp/oauth/token`,
`/mcp/oauth/register` and `/mcp/oauth/revoke`. These paths must reach the native
server, and metadata must be reachable without a bearer token. Unauthenticated
MCP requests return `401` with `WWW-Authenticate` discovery information.
Proxying only the `/mcp` path is insufficient for OAuth.

The bundled Caddy proxy forwards the whole dedicated hostname. An existing
website needs the additional OAuth routes below. Client-specific callback and
account requirements are in [CLIENTS.md](CLIENTS.md); protocol conformance
does not by itself prove a connection inside every app.

### Add `/mcp` to an existing nginx website

Keep the website's existing HTTPS `server` block, certificate, document root
and other locations. Add these locations inside that block, replacing
`8787` if the native listener uses another port:

```nginx
location = /mcp {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header Authorization $http_authorization;
    proxy_set_header Connection "";
    proxy_pass_request_headers on;
    proxy_pass_request_body on;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_cache off;
    proxy_next_upstream off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    client_max_body_size 16m;
}

# OAuth endpoints and metadata only; preserve other /.well-known routes.
location ~ ^/(mcp/oauth/(authorize|token|register|revoke)|\.well-known/oauth-(protected-resource(/mcp)?|authorization-server(/mcp/oauth)?))$ {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header Authorization $http_authorization;
    proxy_set_header Connection "";
    proxy_pass_request_headers on;
    proxy_pass_request_body on;
    proxy_buffering off;
    proxy_cache off;
    proxy_next_upstream off;
    client_max_body_size 1m;
}
```

There is deliberately no trailing slash or URI after the upstream port:
nginx forwards the selected paths unchanged. Header forwarding retains MCP
session and protocol headers; methods including POST, GET, DELETE and OPTIONS
reach the server unchanged. Buffering and caching are disabled for streaming,
and upstream retries are disabled. See the [nginx proxy module
reference](https://nginx.org/en/docs/http/ngx_http_proxy_module.html).

Add `--allowed-host website.example.com` to the native service. Use the
connector URL `https://website.example.com/mcp` without a trailing slash.
Check inherited site rules for redirects or method restrictions affecting this
location, including earlier regex locations or `^~` prefixes that could take
precedence over the OAuth routes. Validate the configuration before reloading
the existing nginx service; on a Linux host with systemd:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

The native `/healthz` can remain loopback-only; it need not replace any website
route. Recheck the site's normal page, the MCP URL and public OAuth metadata
after reload.

### Persistent public URL with Tailscale Funnel

On a Tailscale-enrolled host with Funnel enabled, inspect existing routing
before choosing a port:

```bash
tailscale serve status --json
tailscale funnel status --json
```

This example reserves an **unused** Funnel HTTPS port `8443`, leaving an
existing website or Serve listener on `443` alone. If `8443` already has a
handler, select an unused allowed port (`443`, `8443` or `10000`), or integrate
with your existing proxy deliberately. Do not reset the Serve/Funnel
configuration or replace an occupied listener.
Serve/Funnel visibility applies to the whole port: enabling Funnel on an
existing private Serve port makes that port public. See [Funnel requirements
and limitations](https://tailscale.com/docs/features/tailscale-funnel#requirements-and-limitations).

Keep the authenticated native service on `127.0.0.1:8787`, and add
`--allowed-host node.example-tailnet.ts.net:8443` using the actual hostname
reported by Tailscale. Then configure the dedicated listener:

```bash
tailscale funnel --bg --https=8443 http://127.0.0.1:8787
tailscale funnel status
```

Use the reported URL with `/mcp` appended, for example
`https://node.example-tailnet.ts.net:8443/mcp`. `--bg` retains the Funnel
configuration across reboots; the Ostadix service must also be installed using
the service instructions below. Funnel is publicly reachable and does not
replace the MCP bearer or native OAuth authentication. Enable OAuth using the
exact Funnel URL, including its port. See the [official Funnel CLI
reference](https://tailscale.com/docs/reference/tailscale-cli/funnel).

To remove only this dedicated listener:

```bash
tailscale funnel --bg --https=8443 off
```

### Use a different local port

If `8787` is occupied, choose a free loopback port, for example `18787`. Change
the server's `--bind` to `127.0.0.1:18787`, the proxy upstream to
`http://127.0.0.1:18787`, and every scheduled or manual updater restart command
to include `--health-url http://127.0.0.1:18787/healthz`. For example:

```bash
curl --fail http://127.0.0.1:18787/healthz
MCP_BASE="$HOME/.local/share/ostadix-mcp"
python3 "$MCP_BASE/state/current/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" update \
  --restart systemd-user --service-name ostadix-mcp-http \
  --health-url http://127.0.0.1:18787/healthz
```

Apply the same arguments in the copied systemd units or generated launchd
plists. The external URL and `--allowed-host` refer to the proxy's public
authority, not this internal port.

### Configure the chat client

Configure a remote MCP client with these values, using its own configuration
format:

| Setting | Value |
| --- | --- |
| Transport | Streamable HTTP / HTTP MCP |
| URL | `https://mcp.example.com/mcp` |
| Authentication for chat-app connector flows | OAuth with native OAuth enabled above |
| Header, when the client supports custom headers | `Authorization: Bearer <contents of token file>` |

**Authentication compatibility:** native OAuth is the common route for
authenticated hosted chat apps. Enable it explicitly using
`--oauth-public-url` and `--oauth-state-dir`; a token file alone supplies
static bearer authentication. In a client's OAuth setup, choose automatic
registration/DCR and leave optional client credentials empty. See the
[per-app guide](CLIENTS.md) for current configuration examples, callbacks,
account limits and direct-header alternatives. TLS proxies such as Caddy and
nginx forward the native OAuth endpoints; they do not add OAuth themselves.

The no-auth option works with no-auth remote MCP clients only when the server
was explicitly started with `--allow-unauthenticated`; a publicly reachable
instance then allows anyone who can reach it to invoke its tools. There is no
claim that this one URL is accepted by every chatbot, account plan or client
transport version. The independent smoke proves the protocol endpoint, not a
specific chatbot's UI registration or a real public TLS deployment.

## Upgrade manually or regularly

The tracked updater builds each incoming Git commit in its own release
checkout, runs the native HTTP and OAuth smokes, then switches a `current` symlink. It
does not pull, reset or replace your development checkout. A failed build or
smoke leaves the previous release selected. Credentials and scheduler files
live outside these release directories.

Each new managed release includes a Git source manifest, matching installation
manifests in the two executable directories and a receipt that binds their
SHA-256 digests. The updater removes write permissions and rechecks the
source and executables. Use the updated launcher to check again at startup.
The owning account can change these permissions. The doctor reports local
integrity separately from publisher authentication. Use a writable directory
outside the release for compilation outputs and caches.

For Lean verification, install the exact compiler before enabling it.
Set `OSTADIX_LEAN_VERSION` to the version number and `OSTADIX_LEAN` to the
matching absolute compiler path in the server environment. The installer
defaults to 4.24.0. Test with `scripts/smoke_ostadix_mcp.py --require-lean`
with the pinned compiler first on PATH.

Prepare a stable controller checkout and an initial release under your own
account. This assumes the prerequisites were installed above:

```bash
MCP_BASE="$HOME/.local/share/ostadix-mcp"
mkdir -p "$MCP_BASE"
git clone https://github.com/lostadi/OSTADIX.git "$MCP_BASE/controller"
python3 "$MCP_BASE/controller/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" update \
  --repo https://github.com/lostadi/OSTADIX.git --branch master
```

The chosen repository and branch are retained in updater state. Use a branch
containing this feature: cloning an older branch or commit without the HTTP
setup files cannot install it. The updater needs network access to Git and to
uncached locked build dependencies. It executes code from the configured
repository and branch under your service account.

To launch that release manually, use the stable runner, which derives the
runtime/backends paths from the selected release:

```bash
python3 "$MCP_BASE/controller/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" run -- \
  --transport http --bind 127.0.0.1:8787 \
  --token-file "$HOME/.config/ostadix-mcp/token" \
  --allowed-host mcp.example.com
```

Check or upgrade on demand:

```bash
python3 "$MCP_BASE/state/current/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" check
python3 "$MCP_BASE/state/current/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" status
python3 "$MCP_BASE/state/current/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" update
```

A plain `update` changes the selected release; an already-running process
continues using its old release until restarted. With a registered service,
pass `--restart systemd-user --service-name ostadix-mcp-http` or
`--restart launchd --service-name com.ostadix.mcp-http`; OpenRC user services
and runit (Termux included) use `--restart openrc-user` and `--restart runit`
with `--service-name ostadix-mcp-http`. To roll back, invoke
`rollback` with the same restart options. Keep sufficient disk space for
source trees, compiled artifacts and the previous working release.

When restarting a service, the updater checks
`http://127.0.0.1:8787/healthz` for readiness. Change `--health-url` if your
listener address or port differs. A failed restart/readiness check restores
the previous selection and attempts to restart that release.

Scheduled checks and the manual commands above run the updater from the
current verified release, so updater code advances along with server code.
The controller checkout remains the bootstrap and stable service-launcher
location. Refresh that checkout and its copied service templates deliberately
when their configuration changes:

```bash
git -C "$MCP_BASE/controller" pull --ff-only
```

### Incremental builds and the one-command rebuild

`update --incremental` builds in one long-lived checkout per build profile,
`state/incremental/PROFILE/checkout`, instead of a new checkout per commit.
Moving that checkout to the next commit with `git checkout` rewrites only the
files that differ between the two commits. Unchanged files keep their older
modification times, so Cargo recompiles only the crates whose inputs changed,
plus their dependents. The first incremental build of each profile is a full
build.

Each checkout feeds exactly one cache, `state/incremental/PROFILE/cache`.
Incremental builds ignore `OSTADIX_MCP_BUILD_CACHE`, because Cargo's freshness
check is only sound while every artifact in a cache came from the same tree;
for the same reason an interrupted build is still correct on the next run. The
built binaries are copied into a fresh release checkout, which runs the
relocated HTTP and OAuth smokes before it can be selected.

`--profile fast` keeps the release profile's optimization level, panic, strip
and overflow settings, but turns off link-time optimization, uses 256 codegen
units and enables incremental rustc. Its release is named `COMMIT-fast`. The
default `--profile sealed` is the repository's release profile. A fast build
never replaces a release of the same commit, while a sealed build replaces the
fast release of its commit. `--expect-current RELEASE` makes an update do
nothing unless that release is still selected. `--keep-releases N` keeps the
current, the previous and the newest releases up to N after a switch, removing
the rest with `git worktree remove`; 0, the default, keeps every release. Each
update also removes candidate checkouts that an interrupted update left in
`staging`, and rebuilds a release that was left unverified. No update builds or
selects a commit listed in `state/rejected-commits` unless it names that commit
with `--allow-rejected`, and `--wait-for-lock` waits for a running update or
rollback instead of failing.

`scripts/ostadix_rebuild.O` runs the whole sequence on the machine that hosts
the MCP. It starts `scripts/ostadix_rebuild.py` as the transient user unit
`ostadix-rebuild.service`, so restarting the MCP cannot end it. The unit uses
the `PATH` and `CARGO_BUILD_JOBS` of `ostadix-mcp-http-update.service`. It
does not run inline inside the MCP service, whose restart would end it.

```bash
o run "$MCP_BASE/state/current/scripts/ostadix_rebuild.O"
journalctl --user -u ostadix-rebuild -f
cat "$MCP_BASE/state/rebuild/status.json"
```

The orchestrator first probes every remembered mesh peer with the selected
release's `octl`, running a one-line Bash document on each (`--no-peer-probes`
turns this off). One fetch then fixes the commit every tier builds, and the
Rust channel that commit's `rust-toolchain.toml` pins is installed with rustup
if it is missing. It runs the fast tier, then after the switch it points the
runtime commands in `~/.local/bin` at `state/current` with links, keeping the
files they replace under `state/rebuild/shell-backups`. From then on those
commands follow every switch and rollback. It then checks the mesh node:

1. `scripts/smoke_ostadix_mcp_node.py` runs a disposable loopback node with
   the new binaries.
2. Every peer that answered before must answer the new `octl`; each peer gets
   a second probe before it counts as silent. A peer that answers neither
   release no longer counts against the new one.
3. `ostadix-node.service` restarts, must listen on port 7337, and must not
   restart itself during the following seconds. A node unit that was not
   running when the run started is left stopped; one that was still starting
   is restarted, but its liveness then does not count against the release.

Any failure adds the commit to `state/rejected-commits` and rolls the MCP back,
restarting the node on the previous release. Every later update skips that
commit until a newer one lands, the daily `update` included.
`--retry-rejected` tries it again; the commit stays listed until its node checks
pass, so the daily update keeps skipping it meanwhile. The run writes
`state/rebuild/needs-attention.json`, and later runs stop until someone removes
that file, when the rollback fails, when the node does not come back after it,
when an update that ran during the rollback's wait leaves another release
selected, or when the restored release's own updater predates
`state/rejected-commits` (stop `ostadix-mcp-http-update.timer` until a newer
commit lands; the file says so). Finally the sealed tier
builds the same commit and, after its switch, repeats the node checks. A switch
that the daily update makes while the orchestrator waits for it, at the first
fetch or before a tier, is checked the same way.

The orchestrator runs the updater from a private copy in `state/rebuild`, so
pruning a release cannot remove the code a later rollback needs, and passes
`--wait-for-lock`, so it waits, without a deadline, behind a running update.
It stops before building if the node unit is not loaded; pass
`--node-service ''` on a machine without a mesh node.

The daily update still selects new commits on its own, without the node checks
or a node restart. The orchestrator checks only the switches it makes and those
it sees while it runs; a release the daily update selected between runs is
already current when the next run starts and is not node-checked.

A fast release's receipt records its directory name as `commit` and the commit
it was built from as `source_commit`, so service launchers and validators from
before this change still start it. An updater from before this change cannot
run `update` while a fast release is selected; the daily update uses the
selected release's own updater, which can.

Pass orchestrator options in `OSTADIX_REBUILD_ARGS`, for example
`OSTADIX_REBUILD_ARGS="--tiers fast"` or `--dry-run`. The MCP restart options
not given there (`--restart`, `--mcp-service`, `--health-url` and
`--health-timeout`) come from the scheduled update's unit,
`ostadix-mcp-http-update.service`, so a rebuild restarts and health-checks
the MCP on the address the daily update uses; `--update-unit ''` turns that
off. A second run refuses to start while one is active. Stopping
`ostadix-rebuild.service` is safe: the next run continues from the same
checkouts.

### Let the full install register the service

`./install full` (the same as `./setup.sh --full`) ends with an optional step
that does the work of the sections below for you: it creates the token if
there is none, prepares the controller checkout and the first release, then
registers the server and its daily updater with the per-user service manager
it finds. The step never needs root and never stops the install. On a machine
that cannot host the service it prints one `[skip] MCP service: ...` line that
says why, and the install carries on.

```bash
./install full                                    # the service step runs last
./install full --dry-run                          # print what it would do, change nothing
./install full --no-mcp-service                   # leave the step out
OSTADIX_MCP_HOST=mcp.example.com ./install full   # also set the public host name
bash scripts/install_ostadix_mcp_service.sh --help
```

The step can also run alone, at any time, with
`bash scripts/install_ostadix_mcp_service.sh`. It picks the service manager in
this order:

| Host | Used when | What is installed |
| --- | --- | --- |
| macOS | the account has a launchd GUI session | the two launchd agents described below |
| Termux | `termux-services` is installed | two service directories linked into `$PREFIX/var/service` |
| Linux with systemd | `systemctl --user` answers for this account | the three user units described below, plus a `10-install.conf` drop-in for each service |
| Linux with OpenRC | user services are available (OpenRC 0.62 or newer, `XDG_RUNTIME_DIR` set) | two scripts in `~/.config/rc/init.d`, added to the user `default` runlevel |
| Linux with runit | `sv` is installed and `$SVDIR`, `~/service` or `~/.config/service` is a writable service directory | two service directories under `$MCP_BASE/sv`, linked into that directory |

`--init systemd-user|launchd|openrc-user|runit|termux` (or `OSTADIX_MCP_INIT`)
picks one yourself, and `--init none` turns the step off. Anything else, such
as a root shell, a system without a per-user service manager, no Python 3.10
or newer, or a first release that cannot be built because Git or Cargo is
absent, is a skip with a note. The OpenRC, runit and Termux paths have been
exercised with stand-in service managers only; they have not yet been
qualified on those systems.

What the step leaves alone and what it assumes:

- **An existing install is never changed.** If a unit, a drop-in folder, a
  plist or a service directory for the connector is already there, the step
  reports it and exits. Your overrides, port and host name stay as they are.
  To let the step install again, remove those files yourself first.
- **Local by default.** Without `--host NAME` (or `OSTADIX_MCP_HOST`) the
  service listens on `127.0.0.1:8787` with the bearer token and no public host
  name. With it, the step adds the `--allowed-host` and OAuth arguments for
  that name; the HTTPS front end is still yours to set up, as described above.
  `--bind ADDR:PORT` (or `OSTADIX_MCP_BIND`) changes the listen address.
- **The updater follows this checkout's origin**, or
  `https://github.com/lostadi/OSTADIX.git` when the origin is a local path or
  carries credentials. `OSTADIX_MCP_REPO` and `OSTADIX_MCP_BRANCH` override it
  for the first release; after that the updater's own state decides.
- **The first release is a build of its own** under
  `~/.local/share/ostadix-mcp` (`OSTADIX_MCP_BASE`), separate from the checkout
  you ran the install in, so a first run includes a second build and takes
  correspondingly longer.
- **A `--prefix` install skips the step**, because the service lives in your
  account rather than in the prefix. Run the script yourself if you want both.

systemd values for this machine (the interpreter, `PATH`, listen address and
host name) go into `10-install.conf` drop-ins beside the stock units, so the
unit files stay identical to the templates and a later drop-in of your own,
such as `20-local.conf`, wins.

OpenRC, runit and Termux have no timer, so the daily updater is a second small
service that sleeps between checks. Both services run
`$MCP_BASE/bin/ostadix-mcp-http-launch`, which reads `$MCP_BASE/service.env`;
edit that file and restart the service to change the listen address, host name
or update interval. Logs are `server.log` and `update.log` under `$MCP_BASE`.

```bash
rc-service --user ostadix-mcp-http status        # OpenRC
sv status ~/service/ostadix-mcp-http             # runit
sv status "$PREFIX/var/service/ostadix-mcp-http" # Termux
```

### Linux: systemd user service and daily updates

Create the token and initial release first. Copy the three unit templates,
then replace both `--allowed-host mcp.example.com` and
`--oauth-public-url https://mcp.example.com/mcp` in the server unit with your
public hostname and exact MCP URL. Adjust the Python path or `PATH` if your
dependencies are elsewhere:

```bash
mkdir -p "$HOME/.config/systemd/user"
cp "$MCP_BASE/controller/deployment/mcp/ostadix-mcp-http.service" \
   "$MCP_BASE/controller/deployment/mcp/ostadix-mcp-http-update.service" \
   "$MCP_BASE/controller/deployment/mcp/ostadix-mcp-http-update.timer" \
   "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
systemctl --user enable --now ostadix-mcp-http.service
systemctl --user enable --now ostadix-mcp-http-update.timer
systemctl --user list-timers ostadix-mcp-http-update.timer
```

The timer checks daily with up to 30 minutes of jitter, and catches up after
an inactive period using systemd's
[`Persistent` timer behavior](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html).
Updates restart the service only after promotion. To keep user services
running after logout, an administrator can enable lingering for the selected
account with `loginctl enable-linger USER`. The templates do not require root
for builds or Ostadix execution.

```bash
journalctl --user -u ostadix-mcp-http.service -f
journalctl --user -u ostadix-mcp-http-update.service
systemctl --user start ostadix-mcp-http-update.service
```

### macOS: launchd user service and daily updates

Create the token and initial release first. Materialize the two checked-in
plist templates with absolute paths and your hostname. `launchd` does not
expand shell variables in `ProgramArguments`, so the following uses Python's
plist writer rather than relying on textual XML replacements:

```bash
MCP_BASE="$HOME/.local/share/ostadix-mcp" MCP_HOST=mcp.example.com python3 - <<'PY'
import os, pathlib, plistlib, sys
home = pathlib.Path.home()
base = pathlib.Path(os.environ['MCP_BASE']).resolve()
values = {
    '__HOME__': str(home), '__BASE__': str(base),
    '__PYTHON__': sys.executable, '__HOST__': os.environ['MCP_HOST'],
    '__PATH__': os.environ['PATH'],
}
def replace(value):
    if isinstance(value, str):
        for token, replacement in values.items():
            value = value.replace(token, replacement)
        return value
    if isinstance(value, list):
        return [replace(item) for item in value]
    if isinstance(value, dict):
        return {key: replace(item) for key, item in value.items()}
    return value
destination = home / 'Library/LaunchAgents'
destination.mkdir(parents=True, exist_ok=True)
for name in ('com.ostadix.mcp-http', 'com.ostadix.mcp-http-update'):
    source = base / 'controller/deployment/mcp' / (name + '.plist')
    with source.open('rb') as stream:
        config = replace(plistlib.load(stream))
    with (destination / (name + '.plist')).open('wb') as stream:
        plistlib.dump(config, stream)
PY
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.ostadix.mcp-http.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.ostadix.mcp-http-update.plist"
```

The server runs in the logged-in user's GUI domain. The updater runs when
loaded and every 86,400 seconds while that agent is loaded; it does not wake a
powered-off Mac. For an always-on headless host, use an administrator-managed
launch daemon or a Linux service instead. Inspect `server.log` and `update.log`
under `$MCP_BASE`; logs are ordinary files and can be rotated by your chosen
host policy.

### Disable scheduling without removing the installed connector

On Linux:

```bash
systemctl --user disable --now ostadix-mcp-http-update.timer
```

On macOS:

```bash
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.ostadix.mcp-http-update.plist"
```

With OpenRC user services, runit or Termux the updater is a service of its
own, so stop that one and leave the server running:

```bash
rc-service --user ostadix-mcp-http-update stop                 # OpenRC
rc-update --user del ostadix-mcp-http-update default
sv down ~/service/ostadix-mcp-http-update                      # runit
rm ~/service/ostadix-mcp-http-update
sv down "$PREFIX/var/service/ostadix-mcp-http-update"          # Termux
rm "$PREFIX/var/service/ostadix-mcp-http-update"
```

`rm` removes only the link; the service directory stays under `$MCP_BASE/sv`,
and linking it back turns the updater on again.

Leave the server service loaded if you want to keep using its current
release. Manual update, status and rollback commands remain available.

## Move the connector to another host or directory

Rebuild on the destination from the same source commit, using its own native
toolchain and backend dependencies. Do not copy only `ostadix-mcp`: it depends
on the matching runtime, scripts and `backends/`. A move between CPU
architectures or operating systems requires a native rebuild. Optional tools,
SDKs and project data also need to exist on the destination for the same
execution capabilities to remain available.

For a managed installation, record the repository, branch and selected commit
on the source host:

```bash
MCP_BASE="$HOME/.local/share/ostadix-mcp"
cat "$MCP_BASE/state/config.json"
git -C "$MCP_BASE/state/current" rev-parse HEAD
python3 "$MCP_BASE/state/current/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" status
```

Create a **fresh** managed state on the destination, after installing the host
requirements above. Set these values to the recorded repository, branch and
full commit ID, then build that exact release:

```bash
MCP_REPO=https://github.com/lostadi/OSTADIX.git
MCP_BRANCH=master
MCP_COMMIT=PASTE_RECORDED_FULL_COMMIT_ID
MCP_BASE="$HOME/.local/share/ostadix-mcp"
mkdir -p "$MCP_BASE"
git clone --branch "$MCP_BRANCH" "$MCP_REPO" "$MCP_BASE/controller"
python3 "$MCP_BASE/controller/scripts/update_ostadix_mcp_http.py" \
  --state-dir "$MCP_BASE/state" update \
  --repo "$MCP_REPO" --branch "$MCP_BRANCH" --commit "$MCP_COMMIT"
```

The commit must still be reachable from the configured branch. `--commit`
selects this installation's release; it does not permanently pin future
updates. Leave scheduled updates disabled until cutover is complete. An
unpinned update afterward follows the configured branch.

Do not move `state/` wholesale or edit its verification receipts to make it
appear portable. Receipts include the absolute verified release root, and Git
worktrees refer to the managed repository's paths. There is no state relocation
command. The same fresh-build procedure applies when changing the managed
base directory on one machine. Preserve the old installation for rollback
until the replacement is verified.

Provision the destination credential separately. Either generate a new token
with the earlier command and update the clients, or copy the existing token
over authenticated SSH to retain their current credentials. For example, on
the destination, after checking the source host's SSH identity:

```bash
mkdir -p "$HOME/.config/ostadix-mcp"
chmod 700 "$HOME/.config/ostadix-mcp"
scp -p old-user@old-host:.config/ostadix-mcp/token \
  "$HOME/.config/ostadix-mcp/token"
chmod 600 "$HOME/.config/ostadix-mcp/token"
```

Keep credentials outside Git and release trees. Provision native OAuth's
state directory separately. Starting with fresh OAuth state requires clients
to reconnect; copying it requires a consistent backup with the old process
stopped and the same public resource/issuer URLs. Do not run two independent
issuers against one mutable state directory. Copy any required
projects and durable data through your normal backup or transfer process,
and update absolute project paths, environment variables and service-account
permissions. Tools invoked through the new URL operate on the new host.

Install the destination's systemd or launchd templates using the instructions
above. Regenerate paths rather than copying a plist with the old username or
Python executable. Update the service's token path, allowed hosts/origins,
listener port and the updater's matching `--health-url`; configure its proxy
without replacing existing website or Serve routes.

Before redirecting clients, check local `/healthz`, then use an MCP client
against the new HTTPS `/mcp` URL with the intended authentication. Verify
initialization, tool listing, `o_env` and `o_smoke`, and a representative tool
that uses the destination's required backend. Also check that the existing
website still loads. The build smoke starts a separate temporary local
server; it does not test the deployed proxy or public URL.

For a custom domain, provision HTTPS on the destination, test it, then switch
the domain's DNS/proxy destination. Keeping the same public hostname and token
keeps the client configuration stable. A new Tailscale node normally has its
own Funnel hostname: use the URL that node reports and update the clients
unless you have deliberately retained the original public route. Reconnect
clients and repeat the authenticated checks after the switch.

MCP sessions, intent handles and managed jobs cannot move between server
processes. Finish or explicitly cancel outstanding work before cutover; retain
its outputs separately and do not automatically replay calls whose completion
is unknown. Keep the old service available until the new endpoint passes its
checks, then stop the old service and its updater. Enable updates on the new
host when ready.

For an unmanaged source checkout, a fresh clone at the recorded commit plus
`bash scripts/setup_ostadix_mcp_http.sh --build-runtime` is the corresponding
migration and includes the local HTTP smoke. Point `O_LANG_ROOT`,
`O_BACKENDS_DIR`, `PATH` and service commands at the new checkout, and follow
the same credential, proxy and client checks. Copying prebuilt artifacts from
a different host is not a substitute for this verification.
