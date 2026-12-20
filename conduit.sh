#!/usr/bin/env bash
# conduit — home-side launcher. Fire up a flow by name:
#
#   conduit <name> <producer command...>
#
# The producer's stdout is sealed end-to-end and sent to
#   wss://$CONDUIT_HOST$CONDUIT_BASE/<name>
# Downlink (anything coming back) is written to THIS function's stdout, so you
# can pipe it onward.
#
# Examples:
#   conduit mqtt    mosquitto_sub -h localhost -t '#' -F '%t %p'
#   conduit sensors rtl_433 -F json
#   conduit mqtt mosquitto_sub -h localhost -t up/# -F '%t %p' | mosquitto_pub -l -t down/local
#
# Config — export once (e.g. in ~/.conduitrc, then `source ~/.conduitrc`):
#   CONDUIT_PSK    shared key, identical to the switchboard   (required)
#   CONDUIT_HOST   e.g. tunnel.example.com                   (required)
#   CONDUIT_TOKEN  bearer token, if the switchboard checks one (optional)
#   CONDUIT_BASE   path prefix on the switchboard             (default: /c)
#   CONDUIT_DIR    where bridge.py + securechannel.py live     (default: /opt/conduit)

conduit() {
  local name="$1"; shift || true
  if [ -z "$name" ] || [ "$#" -eq 0 ]; then
    echo "usage: conduit <name> <producer command...>" >&2
    return 2
  fi
  "$@" | ROLE=connect \
    PSK="$CONDUIT_PSK" TOKEN="${CONDUIT_TOKEN:-}" \
    URL="wss://${CONDUIT_HOST}${CONDUIT_BASE:-/c}/${name}" \
    RELINK_SECS="${CONDUIT_RELINK:-0}" \
    python3 -u "${CONDUIT_DIR:-/opt/conduit}/bridge.py"
}

# Allow running directly too:  ./conduit.sh <name> <producer...>
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  conduit "$@"
fi
