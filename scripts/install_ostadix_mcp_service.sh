#!/usr/bin/env bash
# Install the Ostadix MCP HTTP connector as a per-user service with a daily
# updater, when this machine can run one.
#
# `./setup.sh --full` (and so `./install full`) calls this as an optional last
# step. It also runs alone:
#
#   bash scripts/install_ostadix_mcp_service.sh [--dry-run] [--host NAME]
#
# Rules this script keeps:
#   * It never needs root and never asks for it.
#   * A machine that cannot host the service gets a printed [skip] note and
#     exit status 0, so the caller's install carries on.
#   * An existing install (unit, plist or service directory) is reported and
#     left exactly as it is, overrides included.
#
# Service managers: systemd user units, launchd agents, OpenRC user services
# (OpenRC 0.62 or newer), runit per-user service directories, and Termux
# (termux-services). See deployment/mcp/README.md.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TEMPLATES="$SOURCE_ROOT/deployment/mcp"
: "${HOME:?HOME must be set}"

SERVICE=ostadix-mcp-http
UPDATE_SERVICE=ostadix-mcp-http-update
LAUNCHD_LABEL=com.ostadix.mcp-http
LAUNCHD_UPDATE_LABEL=com.ostadix.mcp-http-update
DEFAULT_REPO=https://github.com/lostadi/OSTADIX.git
DEFAULT_BIND=127.0.0.1:8787

DRY_RUN=false
WITH_UPDATER=true
PLATFORM=""
INIT="${OSTADIX_MCP_INIT:-auto}"
PUBLIC_HOST="${OSTADIX_MCP_HOST:-}"
BIND="${OSTADIX_MCP_BIND:-$DEFAULT_BIND}"
BASE="${OSTADIX_MCP_BASE:-$HOME/.local/share/ostadix-mcp}"
REPO="${OSTADIX_MCP_REPO:-}"
BRANCH="${OSTADIX_MCP_BRANCH:-master}"
PYTHON="${OSTADIX_MCP_PYTHON:-}"
TOKEN_FILE="$HOME/.config/ostadix-mcp/token"

WHY=""          # why the manager just checked cannot be used
FOUND=""        # what an existing install was recognized by
SV_DIR=""       # runit or Termux service directory
SERVICE_PATH="" # PATH the service runs with
HEALTH_URL=""
PROBLEMS=0

usage() {
  local status="${1:-0}"
  cat <<EOF
Ostadix MCP connector: per-user service and daily updater

Usage:
  bash scripts/install_ostadix_mcp_service.sh [OPTIONS]

Options:
  --dry-run          Print what would be done; change nothing
  --init KIND        auto (default), systemd-user, launchd, openrc-user, runit,
                     termux or none
  --host NAME        Public HTTPS host name for remote clients; adds the
                     allowed-host and OAuth arguments. Without it the service
                     answers on the loopback address with the bearer token.
  --bind ADDR:PORT   Listen address (default $DEFAULT_BIND)
  --no-updater       Install the server service without the daily updater
  -h, --help         Show this help

Environment:
  OSTADIX_MCP_INIT, OSTADIX_MCP_HOST, OSTADIX_MCP_BIND
                       Same as --init, --host and --bind
  OSTADIX_MCP_BASE     Install base (default ~/.local/share/ostadix-mcp)
  OSTADIX_MCP_REPO     Repository the updater follows (default: this
                       checkout's origin, else $DEFAULT_REPO)
  OSTADIX_MCP_BRANCH   Branch it follows (default master)
  OSTADIX_MCP_PYTHON   Python 3.10+ interpreter (default /usr/bin/python3,
                       else python3 on PATH)

Nothing here needs root. A machine that cannot host the service gets a [skip]
note and exit status 0. An existing install is reported and left untouched.
EOF
  exit "$status"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --no-updater) WITH_UPDATER=false; shift ;;
    --init | --host | --bind | --platform)
      if [[ $# -lt 2 ]]; then
        echo "Error: $1 needs a value" >&2
        exit 2
      fi
      case "$1" in
        --init) INIT="$2" ;;
        --host) PUBLIC_HOST="$2" ;;
        --bind) BIND="$2" ;;
        # --platform is how setup.sh hands over the platform it detected.
        --platform) PLATFORM="$2" ;;
      esac
      shift 2
      ;;
    -h | --help) usage 0 ;;
    *)
      echo "Error: unknown option: $1" >&2
      usage 2 >&2
      ;;
  esac
done

case "$INIT" in
  auto | systemd-user | launchd | openrc-user | runit | termux | none) ;;
  *)
    echo "Error: --init must be auto, systemd-user, launchd, openrc-user, runit, termux or none" >&2
    exit 2
    ;;
esac

say() { printf '  %s\n' "$*"; }
warn() { printf '  Warning: %s\n' "$*" >&2; }
skip() {
  printf '  [skip] MCP service: %s\n' "$*"
  exit 0
}
has_cmd() { command -v "$1" >/dev/null 2>&1; }
print_command() {
  printf '[DRY]'
  printf ' %q' "$@"
  printf '\n'
}
run_cmd() {
  if $DRY_RUN; then print_command "$@"; else "$@"; fi
}
# A step that should not abort the rest: report it and count it.
try() {
  if ! run_cmd "$@"; then
    warn "this command failed: $*"
    PROBLEMS=$((PROBLEMS + 1))
  fi
}
# Read-only question to a service manager, bounded where `timeout` exists.
probe() {
  if has_cmd timeout; then
    timeout 10 "$@" >/dev/null 2>&1
  else
    "$@" >/dev/null 2>&1
  fi
}
# Unit files, plists and service.env carry these values as plain text, so only
# characters that need no quoting in any of them are accepted.
is_plain() { [[ -n "$1" && "$1" =~ ^[A-Za-z0-9_@+=:,./-]+$ ]]; }
is_plain_path() { [[ "$1" == /* ]] && is_plain "$1"; }

write_file() { # write_file PATH MODE, content on stdin
  local path="$1" mode="$2" temporary
  if $DRY_RUN; then
    cat >/dev/null
    echo "[DRY] write $path (mode $mode)"
    return
  fi
  mkdir -p "$(dirname "$path")"
  temporary="$path.tmp.$$"
  cat >"$temporary"
  chmod "$mode" "$temporary"
  mv -f "$temporary" "$path"
}

is_termux() { [[ -n "${TERMUX_VERSION:-}" || "${PREFIX:-}" == *com.termux* ]]; }

# --- Which service manager can this account use? -------------------------
# Each check returns 0 (usable), 1 (not this machine's manager) or 2 (it is
# the manager here but cannot be used now, with the reason in WHY). An explicit
# --init skips the "is it this machine's manager" part.

check_systemd() {
  local explicit="$1"
  if [[ "$explicit" != 1 ]]; then
    [[ -d /run/systemd/system ]] || return 1
  fi
  if ! has_cmd systemctl; then
    WHY="systemctl was not found"
    return 2
  fi
  if ! probe systemctl --user show-environment; then
    WHY="systemd is here, but this shell cannot reach your user service manager. Re-run from a normal login session, or first enable lingering with: sudo loginctl enable-linger $(id -un)"
    return 2
  fi
}

check_launchd() {
  local explicit="$1"
  if [[ "$explicit" != 1 && "$PLATFORM" != macos ]]; then return 1; fi
  if ! has_cmd launchctl; then
    WHY="launchctl was not found"
    return 2
  fi
  if ! probe launchctl print "gui/$(id -u)"; then
    WHY="this account has no launchd GUI session. Log in on the Mac's desktop once, then re-run"
    return 2
  fi
}

check_openrc() {
  local explicit="$1"
  if [[ "$explicit" != 1 ]]; then
    [[ -e /run/openrc/softlevel || -d /run/openrc ]] || return 1
  fi
  if ! has_cmd rc-service || ! has_cmd rc-update; then
    WHY="rc-service and rc-update were not found"
    return 2
  fi
  if [[ -z "${XDG_RUNTIME_DIR:-}" ]]; then
    WHY="OpenRC user services need XDG_RUNTIME_DIR. Log in through a session that sets it (OpenRC 0.62 or newer), then re-run"
    return 2
  fi
  if ! probe rc-status --user; then
    WHY="this OpenRC has no running user session for you. User services need OpenRC 0.62 or newer"
    return 2
  fi
}

check_runit() {
  local explicit="$1" candidate
  if ! has_cmd sv; then
    if [[ "$explicit" == 1 ]]; then
      WHY="sv (runit) was not found"
      return 2
    fi
    return 1
  fi
  for candidate in "${SVDIR:-}" "$HOME/service" "$HOME/.config/service"; do
    if [[ -n "$candidate" && -d "$candidate" && -w "$candidate" ]]; then
      SV_DIR="$candidate"
      return 0
    fi
  done
  WHY="runit is here, but you have no per-user service directory. Set one up first (Void: a runsvdir on ~/service), then re-run"
  return 2
}

check_termux() {
  if ! is_termux; then
    WHY="this is not a Termux environment"
    return 2
  fi
  SV_DIR="${SVDIR:-${PREFIX:-/data/data/com.termux/files/usr}/var/service}"
  if ! has_cmd sv || [[ ! -d "$SV_DIR" ]]; then
    WHY="termux-services is not installed. Run: pkg install termux-services, restart Termux, then re-run"
    return 2
  fi
}

choose_init() {
  local status notes="" candidate
  local -a candidates
  if [[ "$INIT" != auto ]]; then
    status=0
    case "$INIT" in
      systemd-user) check_systemd 1 || status=$? ;;
      launchd) check_launchd 1 || status=$? ;;
      openrc-user) check_openrc 1 || status=$? ;;
      runit) check_runit 1 || status=$? ;;
      termux) check_termux || status=$? ;;
    esac
    if [[ "$status" != 0 ]]; then skip "$WHY"; fi
    return
  fi
  if [[ "$PLATFORM" == macos ]]; then
    candidates=(launchd)
  elif is_termux; then
    candidates=(termux)
  else
    candidates=(systemd-user openrc-user runit)
  fi
  for candidate in "${candidates[@]}"; do
    status=0
    WHY=""
    case "$candidate" in
      systemd-user) check_systemd 0 || status=$? ;;
      launchd) check_launchd 0 || status=$? ;;
      openrc-user) check_openrc 0 || status=$? ;;
      runit) check_runit 0 || status=$? ;;
      termux) check_termux || status=$? ;;
    esac
    if [[ "$status" == 0 ]]; then
      INIT="$candidate"
      return
    fi
    if [[ "$status" == 2 ]]; then notes+="${notes:+ Also: }$WHY."; fi
  done
  if [[ -n "$notes" ]]; then skip "$notes"; fi
  skip "no per-user service manager found (systemd user session, launchd, OpenRC user services, runit or Termux)"
}

# --- Is the connector already installed? ----------------------------------

systemd_unit_dir() { printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"; }
openrc_user_dir() { printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/rc"; }
launchd_agent_dir() { printf '%s\n' "$HOME/Library/LaunchAgents"; }

first_existing() {
  local path
  for path in "$@"; do
    if [[ -e "$path" || -L "$path" ]]; then
      FOUND="$path"
      return 0
    fi
  done
  return 1
}

existing_install() {
  local dir
  case "$INIT" in
    systemd-user)
      dir="$(systemd_unit_dir)"
      first_existing "$dir/$SERVICE.service" "$dir/$SERVICE.service.d" \
        "$dir/$UPDATE_SERVICE.service" "$dir/$UPDATE_SERVICE.service.d" \
        "$dir/$UPDATE_SERVICE.timer" && return 0
      if probe systemctl --user cat "$SERVICE.service"; then
        FOUND="the $SERVICE.service unit that systemctl --user already knows"
        return 0
      fi
      ;;
    launchd)
      dir="$(launchd_agent_dir)"
      first_existing "$dir/$LAUNCHD_LABEL.plist" "$dir/$LAUNCHD_UPDATE_LABEL.plist" && return 0
      if probe launchctl print "gui/$(id -u)/$LAUNCHD_LABEL"; then
        FOUND="the $LAUNCHD_LABEL agent that launchd already runs"
        return 0
      fi
      ;;
    openrc-user)
      dir="$(openrc_user_dir)"
      first_existing "$dir/init.d/$SERVICE" "$dir/init.d/$UPDATE_SERVICE" \
        "$dir/runlevels/default/$SERVICE" && return 0
      ;;
    runit | termux)
      first_existing "$SV_DIR/$SERVICE" "$SV_DIR/$UPDATE_SERVICE" \
        "$BASE/sv/$SERVICE" && return 0
      ;;
  esac
  return 1
}

# --- Settings shared by every manager -------------------------------------

choose_python() {
  local candidate version
  local -a candidates=()
  if [[ -n "$PYTHON" ]]; then
    candidates=("$PYTHON")
  else
    candidates=(/usr/bin/python3 "$(command -v python3 2>/dev/null || true)")
  fi
  for candidate in "${candidates[@]}"; do
    [[ -n "$candidate" ]] || continue
    if [[ "$candidate" != /* ]]; then candidate="$(command -v "$candidate" 2>/dev/null || true)"; fi
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    version="$("$candidate" --version 2>&1 || true)"
    if [[ "$version" =~ ^Python\ ([0-9]+)\.([0-9]+) ]] &&
      { ((BASH_REMATCH[1] > 3)) || { ((BASH_REMATCH[1] == 3)) && ((BASH_REMATCH[2] >= 10)); }; }; then
      PYTHON="$candidate"
      return 0
    fi
  done
  return 1
}

choose_repo() {
  local origin=""
  if [[ -n "$REPO" ]]; then return; fi
  if has_cmd git; then
    origin="$(git -C "$SOURCE_ROOT" remote get-url origin 2>/dev/null || true)"
  fi
  # Follow this checkout's origin unless it is a local path or carries a
  # password or token in the address.
  if [[ "$origin" =~ ^(https://|ssh://git@|git@)[A-Za-z0-9._:/~-]+$ ]]; then
    REPO="$origin"
  else
    REPO="$DEFAULT_REPO"
  fi
}

build_service_path() {
  local entry tool resolved joined=""
  local -a entries=("$HOME/.cargo/bin" "$HOME/.local/bin")
  for tool in cargo git cc "$PYTHON"; do
    resolved="$(command -v "$tool" 2>/dev/null || true)"
    if [[ "$resolved" == /* ]]; then entries+=("$(dirname "$resolved")"); fi
  done
  if is_termux && [[ -n "${PREFIX:-}" ]]; then entries+=("$PREFIX/bin"); fi
  if [[ "$PLATFORM" == macos ]]; then entries+=(/opt/homebrew/bin); fi
  entries+=(/usr/local/bin /usr/bin /bin)
  for entry in "${entries[@]}"; do
    is_plain_path "$entry" || continue
    case ":$joined:" in
      *":$entry:"*) ;;
      *) joined+="${joined:+:}$entry" ;;
    esac
  done
  SERVICE_PATH="$joined"
}

build_health_url() {
  local address="$BIND"
  case "$address" in
    0.0.0.0:*) address="127.0.0.1:${address##*:}" ;;
    '[::]:'*) address="[::1]:${address##*:}" ;;
  esac
  HEALTH_URL="http://$address/healthz"
}

server_command() { # the connector's command line; every value is plain text
  printf '%s' "$PYTHON $BASE/controller/scripts/update_ostadix_mcp_http.py --state-dir $BASE/state run -- --transport http --bind $BIND --token-file $TOKEN_FILE"
  if [[ -n "$PUBLIC_HOST" ]]; then
    printf '%s' " --allowed-host $PUBLIC_HOST --oauth-public-url https://$PUBLIC_HOST/mcp --oauth-state-dir $BASE/oauth"
  fi
  printf '\n'
}

update_command() { # update_command RESTART_MODE SERVICE_NAME
  printf '%s\n' "$PYTHON $BASE/state/current/scripts/update_ostadix_mcp_http.py --state-dir $BASE/state update --restart $1 --service-name $2 --health-url $HEALTH_URL"
}

# --- Token and first release (the README's manual steps) -------------------

create_token() {
  local token temporary
  if [[ -s "$TOKEN_FILE" ]]; then return; fi
  if $DRY_RUN; then
    echo "[DRY] write $TOKEN_FILE (mode 600, a new random bearer token)"
    return
  fi
  if ! has_cmd base64 || [[ ! -r /dev/urandom ]]; then
    skip "cannot create the bearer token here (base64 or /dev/urandom is missing)"
  fi
  token="$(head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
  if [[ "${#token}" -lt 43 ]]; then
    skip "cannot create the bearer token here (the random source gave too little)"
  fi
  (
    umask 077
    mkdir -p "$(dirname "$TOKEN_FILE")"
    temporary="$TOKEN_FILE.tmp.$$"
    printf '%s\n' "$token" >"$temporary"
    mv -f "$temporary" "$TOKEN_FILE"
  )
  say "bearer token created at $TOKEN_FILE"
}

first_release() {
  local updater="$BASE/controller/scripts/update_ostadix_mcp_http.py"
  local -a update_args
  if [[ -e "$BASE/state/current" ]]; then
    say "using the release already under $BASE/state"
    return
  fi
  if ! has_cmd git || ! has_cmd cargo; then
    if ! $DRY_RUN; then
      skip "the first connector release needs git and cargo on PATH"
    fi
    say "git and cargo are not both on PATH yet; a real run skips this step unless they are by then"
  fi
  say "building the first connector release under $BASE"
  say "(a build of its own, separate from this checkout; it can take a while)"
  if [[ ! -d "$BASE/controller/.git" ]]; then
    if [[ -e "$BASE/controller" ]]; then
      skip "$BASE/controller exists but is not a git checkout"
    fi
    run_cmd mkdir -p "$BASE"
    if ! run_cmd git clone "$REPO" "$BASE/controller"; then
      skip "could not clone $REPO. Re-run this step when the network is back"
    fi
  fi
  update_args=(--state-dir "$BASE/state" update)
  # The updater remembers its repository in state/config.json after the first run.
  if [[ ! -f "$BASE/state/config.json" ]]; then
    update_args+=(--repo "$REPO" --branch "$BRANCH")
  fi
  if ! run_cmd "$PYTHON" "$updater" "${update_args[@]}"; then
    skip "the first release build did not finish (see the output above). Fix that, then re-run: bash scripts/install_ostadix_mcp_service.sh"
  fi
}

# --- systemd user units ----------------------------------------------------

install_systemd() {
  local dir
  dir="$(systemd_unit_dir)"
  # The stock units go in unmodified; this machine's values live in a drop-in,
  # so a later drop-in of your own (20-*.conf) wins without editing either.
  write_file "$dir/$SERVICE.service" 644 <"$TEMPLATES/$SERVICE.service"
  write_file "$dir/$SERVICE.service.d/10-install.conf" 644 <<EOF
# Written by scripts/install_ostadix_mcp_service.sh for this machine.
# Put your own settings in a later drop-in (for example 20-local.conf).
[Service]
Environment="PATH=$SERVICE_PATH"
WorkingDirectory=$BASE
ExecStart=
ExecStart=$(server_command)
EOF
  if $WITH_UPDATER; then
    write_file "$dir/$UPDATE_SERVICE.service" 644 <"$TEMPLATES/$UPDATE_SERVICE.service"
    write_file "$dir/$UPDATE_SERVICE.timer" 644 <"$TEMPLATES/$UPDATE_SERVICE.timer"
    write_file "$dir/$UPDATE_SERVICE.service.d/10-install.conf" 644 <<EOF
# Written by scripts/install_ostadix_mcp_service.sh for this machine.
[Service]
Environment="PATH=$SERVICE_PATH"
WorkingDirectory=$BASE
ExecStart=
ExecStart=$(update_command systemd-user "$SERVICE")
EOF
  fi
  try systemctl --user daemon-reload
  try systemctl --user enable --now "$SERVICE.service"
  if $WITH_UPDATER; then
    try systemctl --user enable --now "$UPDATE_SERVICE.timer"
  fi
  if has_cmd loginctl &&
    [[ "$(loginctl show-user "$(id -un)" --property=Linger 2>/dev/null || true)" != "Linger=yes" ]]; then
    say "to keep it running after you log out, and start it at boot: sudo loginctl enable-linger $(id -un)"
  fi
  say "logs: journalctl --user -u $SERVICE.service"
}

# --- launchd agents ----------------------------------------------------------

# README.md fills these templates with a plist writer. Plain text replacement
# is safe here only because every value passed is_plain, which rules out
# anything XML or sed would read as syntax.
fill_plist() { # fill_plist TEMPLATE, result on stdout
  sed -e "s|__PYTHON__|$PYTHON|g" -e "s|__BASE__|$BASE|g" \
    -e "s|__HOME__|$HOME|g" -e "s|__PATH__|$SERVICE_PATH|g" "$1" |
    if [[ -n "$PUBLIC_HOST" ]]; then
      sed -e "s|__HOST__|$PUBLIC_HOST|g"
    else
      sed -e '/__HOST__/d' -e '/--oauth-state-dir/d'
    fi |
    sed -e "s|<string>$DEFAULT_BIND</string>|<string>$BIND</string>|" |
    awk -v url="$HEALTH_URL" '
      { print }
      /<string>--service-name<\/string>/ {
        print "    <string>--health-url</string><string>" url "</string>"
      }'
}

install_launchd() {
  local dir domain name
  dir="$(launchd_agent_dir)"
  domain="gui/$(id -u)"
  for name in "$LAUNCHD_LABEL" "$LAUNCHD_UPDATE_LABEL"; do
    if [[ "$name" == "$LAUNCHD_UPDATE_LABEL" ]] && ! $WITH_UPDATER; then continue; fi
    fill_plist "$TEMPLATES/$name.plist" | write_file "$dir/$name.plist" 644
    if ! $DRY_RUN && has_cmd plutil && ! plutil -lint "$dir/$name.plist" >/dev/null; then
      warn "$dir/$name.plist did not pass plutil -lint; it was not loaded"
      PROBLEMS=$((PROBLEMS + 1))
      continue
    fi
    try launchctl bootstrap "$domain" "$dir/$name.plist"
  done
  say "logs: $BASE/server.log and $BASE/update.log"
}

# --- OpenRC user services, runit and Termux -------------------------------

# These managers run one plain command, so they share a small launcher and a
# settings file instead of a long command line in each service file.

# Android has no /bin/sh, so Termux needs the real path in each first line.
posix_shell() {
  if [[ -x /bin/sh ]]; then echo /bin/sh; else command -v sh; fi
}

install_launcher() { # install_launcher RESTART_MODE
  local shell_path
  shell_path="$(posix_shell)"
  sed -e "1s|.*|#!$shell_path|" "$TEMPLATES/ostadix-mcp-http-launch.sh" |
    write_file "$BASE/bin/ostadix-mcp-http-launch" 755
  if [[ -e "$BASE/service.env" ]]; then
    say "kept the existing $BASE/service.env"
  else
    write_file "$BASE/service.env" 600 <<EOF
# Settings for $BASE/bin/ostadix-mcp-http-launch.
# Written by scripts/install_ostadix_mcp_service.sh; edit, then restart the
# service. Set OSTADIX_MCP_HOST to a public HTTPS host name to add the
# allowed-host and OAuth arguments.
OSTADIX_MCP_HOME='$HOME'
OSTADIX_MCP_PATH='$SERVICE_PATH'
OSTADIX_MCP_PYTHON='$PYTHON'
OSTADIX_MCP_BIND='$BIND'
OSTADIX_MCP_HOST='$PUBLIC_HOST'
OSTADIX_MCP_TOKEN_FILE='$TOKEN_FILE'
OSTADIX_MCP_HEALTH_URL='$HEALTH_URL'
OSTADIX_MCP_RESTART='$1'
OSTADIX_MCP_SERVICE='$SERVICE'
OSTADIX_MCP_SVDIR='$SV_DIR'
OSTADIX_MCP_UPDATE_INTERVAL='86400'
EOF
  fi
  # The first daily check is due a day from now, not at the first start.
  if $WITH_UPDATER; then
    date +%s | write_file "$BASE/update.stamp" 600
  fi
}

install_openrc() {
  local dir runner name
  dir="$(openrc_user_dir)"
  runner=/sbin/openrc-run
  if [[ ! -x "$runner" ]]; then runner="$(command -v openrc-run 2>/dev/null || echo /sbin/openrc-run)"; fi
  install_launcher openrc-user
  for name in "$SERVICE" "$UPDATE_SERVICE"; do
    if [[ "$name" == "$UPDATE_SERVICE" ]] && ! $WITH_UPDATER; then continue; fi
    sed -e "1s|.*|#!$runner|" -e "s|__BASE__|$BASE|g" "$TEMPLATES/$name.openrc" |
      write_file "$dir/init.d/$name" 755
    try rc-update --user add "$name" default
    try rc-service --user "$name" start
  done
  say "logs: $BASE/server.log and $BASE/update.log"
}

install_runit() {
  local shell_path name
  shell_path="$(posix_shell)"
  install_launcher runit
  for name in "$SERVICE" "$UPDATE_SERVICE"; do
    if [[ "$name" == "$UPDATE_SERVICE" ]] && ! $WITH_UPDATER; then continue; fi
    sed -e "1s|.*|#!$shell_path|" -e "s|__BASE__|$BASE|g" "$TEMPLATES/$name.runit" |
      write_file "$BASE/sv/$name/run" 755
    # The supervisor starts a service a few seconds after its link appears.
    try ln -s "$BASE/sv/$name" "$SV_DIR/$name"
  done
  say "service directory: $SV_DIR (status: SVDIR=$SV_DIR sv status $SERVICE)"
  say "logs: $BASE/server.log and $BASE/update.log"
}

# --- After the install -------------------------------------------------------

fetch() { # fetch URL, body on stdout
  if has_cmd curl; then
    curl -fsS --max-time 2 "$1" 2>/dev/null
  else
    wget -q -T 2 -O - "$1" 2>/dev/null
  fi
}

check_health() {
  local attempt
  if $DRY_RUN; then
    echo "[DRY] wait for $HEALTH_URL to answer"
    return
  fi
  if ! has_cmd curl && ! has_cmd wget; then
    say "health not checked (neither curl nor wget is here): $HEALTH_URL"
    return
  fi
  for ((attempt = 0; attempt < 30; attempt++)); do
    if [[ "$(fetch "$HEALTH_URL" || true)" == "ostadix-mcp ok" ]]; then
      say "healthy: $HEALTH_URL"
      return
    fi
    sleep 1
  done
  warn "the service is installed, but $HEALTH_URL has not answered yet. Check the logs above"
  PROBLEMS=$((PROBLEMS + 1))
}

# --- Main --------------------------------------------------------------------

if [[ "$INIT" == none ]]; then skip "turned off (--init none)"; fi

if [[ -z "$PLATFORM" ]]; then
  case "$(uname -s 2>/dev/null || echo unknown)" in
    Linux) PLATFORM=linux ;;
    Darwin) PLATFORM=macos ;;
    *) PLATFORM=unknown ;;
  esac
fi
case "$PLATFORM" in
  linux | macos) ;;
  *) skip "the connector service is set up on Linux, macOS and Termux only (this is $PLATFORM)" ;;
esac

if [[ "$(id -u)" == 0 ]]; then
  skip "running as root. The connector is a per-user service; run scripts/install_ostadix_mcp_service.sh as the account that should own it"
fi

if ! is_plain_path "$HOME" || ! is_plain_path "$BASE"; then
  skip "the home or install path has spaces or other characters the service files cannot carry: $BASE"
fi
if [[ ! "$BIND" =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$ ]]; then
  echo "Error: --bind must look like ADDR:PORT, for example $DEFAULT_BIND" >&2
  exit 2
fi
if [[ -n "$PUBLIC_HOST" && ! "$PUBLIC_HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$ ]]; then
  echo "Error: --host must be a bare host name, for example mcp.example.com" >&2
  exit 2
fi
if [[ ! -f "$TEMPLATES/$SERVICE.service" || ! -f "$TEMPLATES/ostadix-mcp-http-launch.sh" ]]; then
  skip "the service templates are missing from $TEMPLATES"
fi

choose_init

if existing_install; then
  say "MCP service: already installed ($FOUND). Left as it is."
  exit 0
fi

if ! choose_python; then
  skip "needs Python 3.10 or newer (set OSTADIX_MCP_PYTHON to its path)"
fi
if ! is_plain_path "$PYTHON"; then
  skip "the Python path has characters the service files cannot carry: $PYTHON"
fi
# A Rust toolchain that setup just installed may not be on this shell's PATH yet.
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
if ! has_cmd cargo && [[ -x "$CARGO_BIN/cargo" ]]; then PATH="$CARGO_BIN:$PATH"; fi
choose_repo
build_service_path
build_health_url

say "MCP service: setting up with $INIT (base $BASE, listening on $BIND)"
# The release comes first: when it cannot be built, the step stops before
# anything is registered or a token is written.
first_release
create_token

case "$INIT" in
  systemd-user) install_systemd ;;
  launchd) install_launchd ;;
  openrc-user) install_openrc ;;
  runit | termux) install_runit ;;
esac

check_health

if [[ -n "$PUBLIC_HOST" ]]; then
  say "connector: https://$PUBLIC_HOST/mcp, once your HTTPS front end forwards to $BIND"
else
  say "connector: http://${HEALTH_URL#http://}" | sed -e 's|/healthz$|/mcp|'
  say "local only, with the bearer token in $TOKEN_FILE. For a public HTTPS name see deployment/mcp/README.md"
fi
if $WITH_UPDATER; then
  say "the daily updater follows $REPO"
fi
if [[ "$PROBLEMS" -gt 0 ]]; then
  warn "MCP service setup finished with $PROBLEMS problem(s) noted above"
  exit 1
fi
if $DRY_RUN; then
  say "MCP service: dry run, nothing was changed"
else
  say "MCP service: installed"
fi
