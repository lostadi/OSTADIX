#!/bin/sh
# Launch helper for service managers that run one plain command: OpenRC user
# services, runit, and Termux (termux-services). The systemd units and launchd
# plists beside this file carry their own command lines and do not use it.
#
# scripts/install_ostadix_mcp_service.sh copies this file to
#   BASE/bin/ostadix-mcp-http-launch
# and writes its settings to BASE/service.env. To change the bind address or
# add a public host name, edit that file and restart the service.
#
#   ostadix-mcp-http-launch BASE serve         run the connector in the foreground
#   ostadix-mcp-http-launch BASE update-once   build, verify and promote the latest release now
#   ostadix-mcp-http-launch BASE update-loop   run update-once once a day (a supervised service)
set -eu

usage() {
  echo "usage: ostadix-mcp-http-launch BASE serve|update-once|update-loop" >&2
  exit 2
}

[ "$#" -eq 2 ] || usage
base="$1"
action="$2"

if [ ! -r "$base/service.env" ]; then
  echo "ostadix-mcp-http-launch: $base/service.env is missing" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$base/service.env"

HOME="${OSTADIX_MCP_HOME:-$HOME}"
PATH="${OSTADIX_MCP_PATH:-$PATH}"
export HOME PATH
if [ -n "${OSTADIX_MCP_SVDIR:-}" ]; then
  # `sv restart NAME` resolves NAME through SVDIR (per-user or Termux directory).
  SVDIR="$OSTADIX_MCP_SVDIR"
  export SVDIR
fi
umask 077
cd "$base"

python="${OSTADIX_MCP_PYTHON:-python3}"
state="$base/state"

serve() {
  set -- "$python" "$base/controller/scripts/update_ostadix_mcp_http.py" \
    --state-dir "$state" run -- --transport http \
    --bind "${OSTADIX_MCP_BIND:-127.0.0.1:8787}" \
    --token-file "${OSTADIX_MCP_TOKEN_FILE:-$HOME/.config/ostadix-mcp/token}"
  if [ -n "${OSTADIX_MCP_HOST:-}" ]; then
    set -- "$@" --allowed-host "$OSTADIX_MCP_HOST" \
      --oauth-public-url "https://$OSTADIX_MCP_HOST/mcp" \
      --oauth-state-dir "$base/oauth"
  fi
  exec "$@" >>"$base/server.log" 2>&1
}

update_once() {
  updater="$state/current/scripts/update_ostadix_mcp_http.py"
  restart="${OSTADIX_MCP_RESTART:-none}"
  # A release cut before the openrc-user and runit restart modes existed
  # rejects them. Promote without a restart then, instead of failing every
  # day; the new release starts serving at the next service restart.
  if [ "$restart" != none ] &&
    ! "$python" "$updater" update --help 2>/dev/null | grep -q -e "$restart"; then
    echo "$(date) this release's updater does not know --restart $restart; promoting without a restart"
    restart=none
  fi
  set -- "$python" "$updater" --state-dir "$state" update --restart "$restart"
  if [ "$restart" != none ]; then
    set -- "$@" --service-name "${OSTADIX_MCP_SERVICE:-ostadix-mcp-http}"
  fi
  if [ -n "${OSTADIX_MCP_HEALTH_URL:-}" ]; then
    set -- "$@" --health-url "$OSTADIX_MCP_HEALTH_URL"
  fi
  "$@"
}

update_loop() {
  interval="${OSTADIX_MCP_UPDATE_INTERVAL:-86400}"
  case "$interval" in '' | *[!0-9]*) interval=86400 ;; esac
  stamp="$base/update.stamp"
  # The stamp survives restarts and reboots, so a machine that was off at the
  # usual hour catches up soon after this service starts again.
  while :; do
    now="$(date +%s)"
    last="$(cat "$stamp" 2>/dev/null || echo 0)"
    case "$last" in '' | *[!0-9]*) last=0 ;; esac
    if [ $((now - last)) -ge "$interval" ]; then
      echo "$now" >"$stamp"
      echo "$(date) checking for an Ostadix MCP update"
      update_once || echo "$(date) update failed with status $?; the next try is in a day"
    fi
    sleep 900
  done >>"$base/update.log" 2>&1
}

case "$action" in
  serve) serve ;;
  update-once) update_once ;;
  update-loop) update_loop ;;
  *) usage ;;
esac
