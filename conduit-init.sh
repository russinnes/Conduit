#!/usr/bin/env bash
# conduit-init — mint one matched key pair, write the HOME .env, and print a
# ready-to-paste block for the SERVER. Run this on the home box.
#
#   ./conduit-init.sh <server-host> [base-path] [forward-topics]
# e.g.
#   ./conduit-init.sh tunnel.example.com /m 'sensors/#,telemetry/#'
#
# The PSK is a real secret: carry it to the server over a trusted channel (an
# SSH session, or a password manager) — never email/chat/a ticket.
set -euo pipefail

SERVER="${1:?usage: conduit-init.sh <server-host> [base-path] [forward-topics]}"
BASE="${2:-/m}"
FORWARD="${3:-#}"

command -v openssl >/dev/null || { echo "need openssl" >&2; exit 1; }
PSK="$(openssl rand -hex 32)"     # 256-bit root key — never transmitted by the tunnel
TOKEN="$(openssl rand -hex 24)"   # 192-bit gate — the proxy can see this one

umask 077                         # new files readable only by you

cat > conduit.home.env <<EOF
# Conduit — HOME end (dials out). Private; do not commit.
ROLE=connect
CONDUIT_URL=wss://${SERVER}${BASE}
RELINK_SECS=3600
MQTT_HOST=mosquitto
# MQTT_USER=
# MQTT_PASS=
FORWARD=${FORWARD}
CONDUIT_PSK=${PSK}
CONDUIT_TOKEN=${TOKEN}
EOF

cat > conduit.server.env <<EOF
# Conduit — SERVER end (listens behind SWAG). Private; do not commit.
ROLE=listen
CONDUIT_BIND=0.0.0.0:8765
MQTT_HOST=mosquitto
# MQTT_USER=
# MQTT_PASS=
FORWARD=${FORWARD}
CONDUIT_PSK=${PSK}
CONDUIT_TOKEN=${TOKEN}
EOF
chmod 600 conduit.home.env conduit.server.env

cat <<EOF

Wrote  conduit.home.env    -> use on THIS (home) box
       conduit.server.env  -> copy to the server (scp, or paste the block below)

──────── paste onto the server (append to your compose .env) ──────────────
$(cat conduit.server.env)
───────────────────────────────────────────────────────────────────────────

SWAG location for the server (path-agnostic for the MQTT bridge):
location ${BASE} {
    include /config/nginx/proxy.conf;
    include /config/nginx/resolver.conf;
    set \$upstream_app conduit-mqtt;
    set \$upstream_port 8765;
    set \$upstream_proto http;
    proxy_pass \$upstream_proto://\$upstream_app:\$upstream_port;
    proxy_http_version 1.1;
    proxy_set_header Upgrade \$http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 86400s;
}

Fill in MQTT_USER/MQTT_PASS on each end to match that host's broker.
The PSK is secret — move it over SSH or a password manager, never email/chat.
Re-run to rotate; update BOTH ends together or they stop talking.
EOF
