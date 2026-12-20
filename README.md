# Conduit

A small, portable, end-to-end-encrypted tunnel that rides `wss://` on port 443.
It looks like ordinary HTTPS traffic, so it passes anything that allows the web,
and because the payload is sealed with your own key, **nothing in the path — your
ISP, a public access point, a CDN, even the reverse proxy terminating TLS — can
read a byte of it.**

Conduit is a dumb, frozen pipe with smart, swappable edges. The two endpoints
never change; when the data you carry changes, you change the small adapter that
feeds the pipe, not the pipe itself.

## Why

`wss://` on 443 is the single most unremarkable traffic on the internet — every
chat app, dashboard, and streaming service holds long-lived WebSocket
connections open for hours. Conduit hides in that crowd. But unlike a plain
reverse-proxied WebSocket (where whoever terminates TLS sees your plaintext),
Conduit wraps the payload in its own authenticated encryption, so the carrier
only ever handles opaque ciphertext.

Use it to bridge MQTT brokers, ship sensor/telemetry streams off a remote box,
pipe `stdin`/`stdout` between machines, or move files — all over one sealed
connection that survives restrictive networks.

## How it works

There are two independent encryption layers, and that separation is the whole
idea:

```
         OUTER: TLS (terminated by the proxy/CDN)
client ───────────────────────► proxy ───────────────────────► server
        [ WebSocket frame:  <inner ciphertext>  ]
         └──────────── INNER: Conduit's own seal ────────────┘
```

- **Outer TLS** is terminated by your reverse proxy (and by a CDN, if you use
  one). They see only the inner ciphertext.
- **Inner layer:** per connection, both ends run an authenticated ephemeral
  **X25519** handshake. Only public keys cross the wire; the shared secret is
  derived locally, so an eavesdropper — including a TLS-terminating CDN — can't
  compute it. A **pre-shared key** is mixed into the key derivation to
  authenticate the exchange and stop an active man-in-the-middle. Traffic is
  sealed with **ChaCha20-Poly1305**.
- **Forward secrecy:** the ephemeral private keys are discarded when the
  connection ends, so a later PSK leak can't decrypt past captures. Set
  `RELINK_SECS` to re-handshake periodically and rotate keys on a live link.

> **Crypto provenance — read this.** The handshake composes vetted primitives
> (X25519 / HKDF-SHA256 / ChaCha20-Poly1305) in a Noise-`NNpsk`-style pattern.
> It is careful and tested, but **not** a formally verified protocol. For
> high-stakes data, swap `securechannel.py` for the
> [`noiseprotocol`](https://pypi.org/project/noiseprotocol/) library (pattern
> `XXpsk2`) — nothing else changes — or run the plain pipe inside WireGuard and
> let an audited layer do the crypto.

## Roles

One crypto core, one Docker image, four interchangeable roles:

| file | role | use it for |
|------|------|------------|
| `securechannel.py` | handshake + AEAD framing | shared core — never edited |
| `bridge.py` | point-to-point pipe | `stdin`/`stdout` streams, typed frames, binary files |
| `switchboard.py` | one endpoint, many flows by subpath | lots of line/message flows over one connection |
| `conduit_mqtt.py` | transparent MQTT↔MQTT bridge | sealed broker-to-broker (Mosquitto bridge, encrypted) |

## Requirements

- Python 3.11+
- `pip install websockets cryptography` (plus `aiomqtt` for the MQTT bridge)
- Any reverse proxy that proxies WebSockets (nginx, Caddy, Traefik, …) on the
  server end, with a TLS cert for your domain
- Docker (for the deployment below), or just Python to run the roles directly

## Deploy (Docker Compose)

Conduit runs as **one image on both ends**. The same compose block goes on both
hosts; each supplies a different `.env`. The only differences are the role and
which local endpoint each side points at.

### 1 · Generate a matched key pair

On either box:

```bash
./conduit-init.sh tunnel.example.com /m 'sensors/#,telemetry/#'
```

This writes a local `.env` and prints a paste-ready block for the other end.
**The PSK is a real secret** — carry it across over a trusted channel (an SSH
session, a password manager), never email or chat.

### 2 · The compose block (identical on both hosts)

Both tunnel variables are passed through; each role uses only the one it needs.

```yaml
services:
  conduit:
    build: .
    command: python3 -u conduit_mqtt.py        # or bridge.py / switchboard.py
    environment:
      - ROLE=${ROLE}                            # listen (server) | connect (client)
      - CONDUIT_PSK=${CONDUIT_PSK}
      - CONDUIT_TOKEN=${CONDUIT_TOKEN}
      - CONDUIT_BIND=${CONDUIT_BIND:-0.0.0.0:8765}   # used when ROLE=listen
      - CONDUIT_URL=${CONDUIT_URL:-}                 # used when ROLE=connect
      - RELINK_SECS=${RELINK_SECS:-0}
      - MQTT_HOST=${MQTT_HOST:-localhost}
      - MQTT_USER=${MQTT_USER:-}
      - MQTT_PASS=${MQTT_PASS:-}
      - FORWARD=${FORWARD:-#}
    restart: unless-stopped
```

### 3 · Per-host `.env`

**Server** (the reachable end, behind the proxy):

```
ROLE=listen
CONDUIT_PSK=<generated>
CONDUIT_TOKEN=<generated>
MQTT_HOST=localhost
FORWARD=sensors/#,telemetry/#
```

**Client** (dials out from behind NAT):

```
ROLE=connect
CONDUIT_URL=wss://tunnel.example.com/m
RELINK_SECS=3600
CONDUIT_PSK=<same as server>
CONDUIT_TOKEN=<same as server>
MQTT_HOST=localhost
FORWARD=sensors/#,telemetry/#
```

### 4 · Reverse-proxy `location` (server only)

```nginx
location /m/ {
    proxy_pass http://conduit:8765;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 86400s;
}
```

`docker compose up -d --build` on both ends. The only asymmetry is that the
server listens and the client dials — forced by reachability (the server is
public, the client is behind NAT), not by the software. Same image, same block,
both sides.

---

## Uses

The deployment above is the same for every role; swap the `command:` and set a
few env vars. Details per role:

### Transparent MQTT bridge — `conduit_mqtt.py`

A real MQTT client on each end. It subscribes to `FORWARD` (a comma list of
topics) on its local broker, forwards matching messages over the sealed tunnel
preserving **topic, QoS, and retain**, and republishes whatever arrives — with a
loop guard so messages don't echo back. It's Mosquitto's own bridge, except the
hop between brokers can't be read by anything in the middle. Set the same
`FORWARD` on both ends and the two brokers mirror each other.

Key vars: `MQTT_HOST/PORT/USER/PASS`, `MQTT_TLS`, `FORWARD`, `QOS`, `MQTT_PROTO`.

### Switchboard — many flows over one connection — `switchboard.py`

Serves one endpoint; the subpath names the flow (`wss://host/c/<flow>`). By
convention each flow is republished to MQTT as `conduit/<flow>`, so a brand-new
flow needs no config here and no proxy change — your per-flow logic lives in
ordinary MQTT subscribers. Point the proxy `location` at `/c/` (prefix) instead
of `/m/`. The `conduit.sh` launcher gives you `conduit <name> <producer…>` on
the client side:

```bash
conduit mqtt    mosquitto_sub -h localhost -t '#' -F '%t %p'
conduit sensors rtl_433 -F json
```

Key vars: `CONDUIT_BROKER`, `CONDUIT_PREFIX`, `CONDUIT_MQTT_USER/PASS`,
`CONDUIT_PUB/SUB` (command templates — point a flow at anything, not just MQTT).

### Point-to-point pipe & files — `bridge.py`

A single sealed pipe: `stdin`/`stdout` streams, typed frames, or binary files.
Try it locally with no proxy, plain `ws://` on localhost — two terminals:

```bash
# listener, interactive both directions
ROLE=listen PSK=test PIPE_STDIN=1 BIND=127.0.0.1:8765 python3 bridge.py
# connector
ROLE=connect PSK=test URL=ws://127.0.0.1:8765 python3 bridge.py
```

Type in either window; it appears in the other. Send a file one way:

```bash
ROLE=connect PSK=test URL=ws://127.0.0.1:8765 PIPE_STDIN=0 \
  SEND_FILE=/path/pic.png python3 bridge.py        # -> ./incoming/pic.png
```

Key vars: `PIPE_STDIN`, `SEND_FILE`, `RELINK_SECS`.

## Configuration reference

**Shared**

| var | required | notes |
|-----|----------|-------|
| `CONDUIT_PSK` | yes | ≥32 bytes of entropy, hex-encoded, identical both ends, never transmitted |
| `CONDUIT_TOKEN` | no | bearer gate in the handshake header; the proxy can see it, so it's a gate, not a data secret |
| `ROLE` | yes | `listen` or `connect` |
| `CONDUIT_BIND` / `CONDUIT_URL` | by role | listen binds; connect dials |
| `RELINK_SECS` | no | reconnect every N seconds to rotate keys (0 = off) |

Per-role vars are listed under each use above.

## Security notes & caveats

- **One PSK = one trust domain.** The switchboard and MQTT bridge share one key
  across all flows. For cryptographically isolated flows, run separate
  point-to-point listeners with separate keys.
- **Best-effort delivery.** A message in flight when the link drops is lost. Add
  app-level sequencing if you need guarantees.
- **The MQTT loop guard is time-windowed** (5s). A genuinely identical
  `topic+payload` republished within that window won't be re-forwarded —
  irrelevant for real telemetry; bump to MQTT v5 user-property tagging if you
  need bit-exact bidirectional duplicates.
- **A bridge is point-to-point** (one peer). Hub-and-spoke fan-out is a separate
  variant.
- **Never commit your `.env`.** Keys are secrets; see `.gitignore`.

## Not a replacement for a VPN

If you just want the outcome and don't need the "looks like HTTPS on 443"
property, [WireGuard](https://www.wireguard.com/) or
[Tailscale](https://tailscale.com/) give you forward-secret, audited transport
with far less to trust. Conduit earns its place specifically when you need to
blend into ordinary web traffic on 443 and keep the payload sealed from the
carrier.

## License

MIT (add a `LICENSE` file). Use at your own risk; see the crypto provenance note
above.
