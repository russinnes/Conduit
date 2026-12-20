#!/usr/bin/env bash
# conduit — home-side launcher. Fire up a flow by name:
#
#   conduit <name> <producer command...>
#
# The producer's stdout is sealed end-to-end and sent to
#   wss://$CONDUIT_HOST$CONDUIT_BASE/[$CONDUIT_NODE/]<name>
# so if CONDUIT_NODE is set, this device's data lands under its own topic branch
# (<PREFIX>/<node>/<name>). Downlink is written to THIS function's stdout.
#
# Examples (with CONDUIT_NODE=site-a):
#   conduit mqtt    mosquitto_sub -h localhost -t '#' -F '%t %p'   # -> conduit/site-a/mqtt
#   conduit sensors rtl_433 -F json                                 # -> conduit/site-a/sensors
#
# Config — export once (e.g. in ~/.conduitrc, then `source ~/.conduitrc`):
#   CONDUIT_PSK    shared key, identical to the switchboard   (required)
#   CONDUIT_HOST   e.g. tunnel.example.com                   (required)
#   CONDUIT_NODE   this device's name, e.g. site-a           (optional; differentiates sources)
#   CONDUIT_TOKEN  bearer token, if the switchboard checks one (optional)
#   CONDUIT_BASE   path prefix on the switchboard             (default: /c)
#   CONDUIT_DIR    where bridge.py + securechannel.py live     (default: /opt/conduit)

conduit() {
  local name="$1"; shift || true
  if [ -z "$name" ] || [ "$#" -eq 0 ]; then
    echo "usage: conduit <name> <producer command...>" >&2
    return 2
  fi
  local node="${CONDUIT_NODE:+${CONDUIT_NODE}/}"      # prepend node segment if set
  "$@" | ROLE=connect \
    PSK="$CONDUIT_PSK" TOKEN="${CONDUIT_TOKEN:-}" \
    URL="wss://${CONDUIT_HOST}${CONDUIT_BASE:-/c}/${node}${name}" \
    RELINK_SECS="${CONDUIT_RELINK:-0}" \
    python3 -u "${CONDUIT_DIR:-/opt/conduit}/bridge.py"
}

# Allow running directly too:  ./conduit.sh <name> <producer...>
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  conduit "$@"
fi
