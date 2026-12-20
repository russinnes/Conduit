#!/usr/bin/env python3
"""conduit_mqtt.py -- secure MQTT<->MQTT bridge over the sealed Conduit tunnel.

Each endpoint is a real MQTT client on its LOCAL broker. It subscribes to a
configured topic list, forwards matching messages over the end-to-end-encrypted
443 tunnel, and republishes messages from the far side onto its local broker --
transparently (same topic, QoS, retain). Two endpoints = one secure broker-to-
broker bridge, and nothing in the path can read a topic or a byte.

This is Mosquitto's bridge feature, except the hop between brokers is sealed.

LOOP PREVENTION: a message republished from the tunnel is fingerprinted for a
few seconds; the local forward-subscription skips it, so it is never echoed
back. Broker-agnostic -- works on MQTT 3.1.1, no v5 properties needed.

Roles: one endpoint ROLE=listen (behind a reverse proxy on your server), one ROLE=connect.
A bridge is point-to-point: the listener serves one peer at a time.

Env (both ends):
  CONDUIT_PSK    required, identical both ends      MQTT_HOST   default localhost
  CONDUIT_TOKEN  optional bearer                    MQTT_PORT   default 1883
  FORWARD        comma topics to bridge (default #) MQTT_USER / MQTT_PASS  optional
  QOS            default 0                          MQTT_TLS=1  TLS to local broker
  CLIENT_ID      default conduit-<role>             MQTT_PROTO  3.1.1 | 5 (default 3.1.1)
Role-specific:
  ROLE=listen    CONDUIT_BIND=0.0.0.0:8765
  ROLE=connect   CONDUIT_URL=wss://host/m   RELINK_SECS=0
"""
import asyncio
import hashlib
import os
import ssl
import struct
import sys
import time

import aiomqtt
import websockets

import securechannel

ROLE = os.environ.get("ROLE", "")
PSK = os.environ["CONDUIT_PSK"].encode()
TOKEN = os.environ.get("CONDUIT_TOKEN", "")
MQTT_HOST = os.environ.get("MQTT_HOST", "localhost")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
MQTT_USER = os.environ.get("MQTT_USER") or None
MQTT_PASS = os.environ.get("MQTT_PASS") or None
MQTT_TLS = os.environ.get("MQTT_TLS", "") == "1"
FORWARD = [t.strip() for t in os.environ.get("FORWARD", "#").split(",") if t.strip()]
QOS = int(os.environ.get("QOS", "0"))
CLIENT_ID = os.environ.get("CLIENT_ID", f"conduit-{ROLE or 'node'}")
PROTO = aiomqtt.ProtocolVersion.V5 if os.environ.get("MQTT_PROTO") == "5" \
    else aiomqtt.ProtocolVersion.V311
MAX_SIZE = 64 * 1024 * 1024
LOOP_TTL = 5.0

# ---- wire frame: [0x01][flags: qos|retain][2B topic len][topic][payload] ------

def encode(topic: str, payload: bytes, qos: int, retain: bool) -> bytes:
    tb = topic.encode("utf-8")
    flags = (qos & 0x03) | (0x04 if retain else 0x00)
    return bytes([0x01, flags]) + struct.pack("!H", len(tb)) + tb + payload


def decode(frame: bytes):
    if not frame or frame[0] != 0x01:
        return None
    flags = frame[1]
    tlen = struct.unpack("!H", frame[2:4])[0]
    topic = frame[4:4 + tlen].decode("utf-8", "replace")
    return topic, frame[4 + tlen:], flags & 0x03, bool(flags & 0x04)


# ---- loop guard: skip forwarding what we just republished from the tunnel -----

_bridged: "dict[bytes, float]" = {}


def _digest(topic: str, payload: bytes) -> bytes:
    return hashlib.blake2b(topic.encode() + b"\x00" + payload, digest_size=16).digest()


def mark_bridged(topic: str, payload: bytes):
    now = time.monotonic()
    d = _digest(topic, payload)
    _bridged[d] = now + LOOP_TTL
    if len(_bridged) > 4096:                      # occasional prune
        for k, exp in list(_bridged.items()):
            if exp <= now:
                _bridged.pop(k, None)


def was_bridged(topic: str, payload: bytes) -> bool:
    exp = _bridged.get(_digest(topic, payload))
    return exp is not None and exp > time.monotonic()


# ---- shared state between the MQTT task and the tunnel task -------------------

class Hub:
    def __init__(self):
        self.out: asyncio.Queue = asyncio.Queue(maxsize=4096)   # local -> tunnel
        self.publish = None                                     # set when connected


async def run_mqtt(hub: Hub):
    tls = ssl.create_default_context() if MQTT_TLS else None
    while True:
        try:
            async with aiomqtt.Client(
                hostname=MQTT_HOST, port=MQTT_PORT,
                username=MQTT_USER, password=MQTT_PASS,
                identifier=CLIENT_ID, protocol=PROTO, tls_context=tls,
            ) as client:
                hub.publish = client.publish
                for t in FORWARD:
                    await client.subscribe(t, qos=QOS)
                print(f"[conduit-mqtt] local broker {MQTT_HOST}:{MQTT_PORT}, "
                      f"forwarding {FORWARD}", file=sys.stderr, flush=True)
                async for m in client.messages:
                    topic = str(m.topic)
                    payload = bytes(m.payload) if m.payload is not None else b""
                    if was_bridged(topic, payload):
                        continue                  # came in via the tunnel; don't echo
                    await hub.out.put(encode(topic, payload, m.qos, bool(m.retain)))
        except Exception as e:  # noqa: BLE001
            hub.publish = None
            print(f"[conduit-mqtt] broker reconnect: {e}", file=sys.stderr, flush=True)
            await asyncio.sleep(2)


async def _carry(ws, tx, rx, hub: Hub):
    async def sender():
        while True:
            frame = await hub.out.get()
            await ws.send(tx.seal(frame))

    async def receiver():
        async for msg in ws:
            dec = decode(rx.open(msg))
            if not dec or hub.publish is None:
                continue
            topic, payload, qos, retain = dec
            mark_bridged(topic, payload)           # before publish, so the sub skips it
            await hub.publish(topic, payload=payload, qos=qos, retain=retain)

    await asyncio.gather(sender(), receiver())


async def run_connect(hub: Hub):
    url = os.environ["CONDUIT_URL"]
    relink = int(os.environ.get("RELINK_SECS", "0"))
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    backoff = 1.0
    while True:
        try:
            async with websockets.connect(url, additional_headers=headers,
                                           ping_interval=20, ping_timeout=20,
                                           max_size=MAX_SIZE) as ws:
                tx, rx = await securechannel.handshake(ws, PSK, initiator=True)
                backoff = 1.0
                print("[conduit-mqtt] tunnel up", file=sys.stderr, flush=True)
                if relink > 0:
                    await asyncio.wait_for(_carry(ws, tx, rx, hub), relink)
                else:
                    await _carry(ws, tx, rx, hub)
        except asyncio.TimeoutError:
            pass                                   # relink -> fresh keys
        except Exception as e:  # noqa: BLE001
            print(f"[conduit-mqtt] tunnel reconnect: {e}", file=sys.stderr, flush=True)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)


async def run_listen(hub: Hub):
    host, _, port = os.environ.get("CONDUIT_BIND", "0.0.0.0:8765").partition(":")
    busy = {"peer": False}

    async def handler(ws):
        if TOKEN and ws.request.headers.get("authorization") != f"Bearer {TOKEN}":
            return
        if busy["peer"]:                           # a bridge is one peer at a time
            return
        busy["peer"] = True
        try:
            tx, rx = await securechannel.handshake(ws, PSK, initiator=False)
            print("[conduit-mqtt] tunnel up", file=sys.stderr, flush=True)
            await _carry(ws, tx, rx, hub)
        except Exception as e:  # noqa: BLE001
            print(f"[conduit-mqtt] peer: {e}", file=sys.stderr, flush=True)
        finally:
            busy["peer"] = False

    async with websockets.serve(handler, host, int(port), ping_interval=20,
                                ping_timeout=20, max_size=MAX_SIZE):
        print(f"[conduit-mqtt] tunnel listening on {host}:{port}",
              file=sys.stderr, flush=True)
        await asyncio.Future()


async def main():
    hub = Hub()
    tunnel = run_connect if ROLE == "connect" else run_listen if ROLE == "listen" else None
    if tunnel is None:
        sys.exit("set ROLE=listen or ROLE=connect")
    await asyncio.gather(run_mqtt(hub), tunnel(hub))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
