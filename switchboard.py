#!/usr/bin/env python3
"""Conduit switchboard — one sealed 443 endpoint, many flows by subpath.

Every client connects under a base path; the subpath after the base becomes the
topic, hierarchy preserved -- so a node segment separates sources:

    wss://host/c/<flow>            -> <PREFIX>/<flow>
    wss://host/c/<node>/<flow>     -> <PREFIX>/<node>/<flow>

The switchboard runs the same end-to-end handshake as the point-to-point bridge
(securechannel.py, unchanged), then bridges that flow by convention:

    uplink    frames from the client        -> stdin of the PUB command
                                               (default: publish to <PREFIX>/<flow>)
    downlink  stdout of the SUB command      -> back to the client as STREAM frames
                                               (default: subscribe <PREFIX>/<flow>/down)

A brand-new flow or node needs nothing here and nothing in the proxy: a new
client on a new subpath just works, and your per-flow logic lives in ordinary
MQTT subscribers (use wildcards: <PREFIX>/+/sensors, <PREFIX>/site-a/#).

This path is line/message oriented (MQTT lines, JSON, sensor text). For binary
blobs or files, use the point-to-point bridge (bridge.py) with its FILE frames.

The PUB/SUB commands are templates you can override, so a flow can land somewhere
other than MQTT without touching code -- e.g. CONDUIT_PUB="tee -a /logs/{flow}.log".

Env:
  CONDUIT_PSK         required, identical on both ends
  CONDUIT_TOKEN       optional bearer, checked on the handshake
  CONDUIT_BIND        default 0.0.0.0:8765
  CONDUIT_BASE        path prefix dropped before routing  (default: /c)
  CONDUIT_BROKER      MQTT host                    (default: mosquitto)
  CONDUIT_PREFIX      topic prefix                 (default: conduit)
  CONDUIT_MQTT_USER   MQTT username                (optional)
  CONDUIT_MQTT_PASS   MQTT password                (optional)
  CONDUIT_MAXCONN     max concurrent flows         (default: 64)
  CONDUIT_PUB         uplink command template      (default: mosquitto_pub ... -l)
  CONDUIT_SUB         downlink command template    (default: mosquitto_sub ... /down)
"""
import asyncio
import os
import re
import shlex
import sys

import websockets

import securechannel

PSK = os.environ["CONDUIT_PSK"].encode()
TOKEN = os.environ.get("CONDUIT_TOKEN", "")
BROKER = os.environ.get("CONDUIT_BROKER", "mosquitto")
PREFIX = os.environ.get("CONDUIT_PREFIX", "conduit")
MQTT_USER = os.environ.get("CONDUIT_MQTT_USER", "")
MQTT_PASS = os.environ.get("CONDUIT_MQTT_PASS", "")
MAXCONN = int(os.environ.get("CONDUIT_MAXCONN", "64"))
BASE = os.environ.get("CONDUIT_BASE", "/c").strip("/")   # path prefix dropped before routing
MAX_SIZE = 64 * 1024 * 1024

_AUTH = (["-u", MQTT_USER] if MQTT_USER else []) + (["-P", MQTT_PASS] if MQTT_PASS else [])
_PUB = os.environ.get("CONDUIT_PUB", "mosquitto_pub -h {broker} {auth} -t {prefix}/{flow} -l")
_SUB = os.environ.get("CONDUIT_SUB", "mosquitto_sub -h {broker} {auth} -t {prefix}/{flow}/down -F %p")

_SAFE = re.compile(r"[^A-Za-z0-9_-]")   # per segment: no MQTT wildcards, no path tricks
_active = 0


def flow_from_path(path: str) -> str:
    """Map a request path to a topic suffix, keeping the hierarchy.

    /c/site-a/mqtt -> 'site-a/mqtt'  (published as <PREFIX>/site-a/mqtt)
    /c/mqtt        -> 'mqtt'
    Each segment is sanitized independently; the base prefix and empty
    segments are dropped, so '+' , '#' and '..' can't leak into the topic.
    """
    parts = [p for p in path.strip("/").split("/") if p]
    if BASE and parts and parts[0] == BASE:
        parts = parts[1:]
    parts = [s for s in (_SAFE.sub("", p) for p in parts) if s]
    return "/".join(parts)


def _cmd(template: str, flow: str):
    # Fill broker/prefix/flow, keep {auth} as a literal token, then expand it to
    # the auth arg list after splitting -- so a password with spaces stays intact.
    filled = template.format(broker=BROKER, prefix=PREFIX, flow=flow, auth="{auth}")
    out = []
    for tok in shlex.split(filled):
        out.extend(_AUTH) if tok == "{auth}" else out.append(tok)
    return out


async def handler(ws):
    global _active
    if TOKEN and ws.request.headers.get("authorization") != f"Bearer {TOKEN}":
        return
    flow = flow_from_path(ws.request.path)
    if not flow:
        return
    if _active >= MAXCONN:
        print("[conduit] at MAXCONN, rejecting", file=sys.stderr, flush=True)
        return
    _active += 1
    try:
        tx, rx = await securechannel.handshake(ws, PSK, initiator=False)
    except Exception as e:  # noqa: BLE001
        print(f"[conduit] {flow}: handshake failed: {e}", file=sys.stderr, flush=True)
        _active -= 1
        return

    up = await asyncio.create_subprocess_exec(
        *_cmd(_PUB, flow), stdin=asyncio.subprocess.PIPE)
    down = await asyncio.create_subprocess_exec(
        *_cmd(_SUB, flow), stdout=asyncio.subprocess.PIPE)
    print(f"[conduit] {flow}: open ({_active} active)", file=sys.stderr, flush=True)

    async def uplink():
        try:
            async for msg in ws:
                data = rx.open(msg)
                up.stdin.write(data[1:])          # strip type byte -> raw stream bytes
                await up.stdin.drain()
        finally:
            if up.stdin:
                up.stdin.close()

    async def downlink():
        while True:
            chunk = await down.stdout.read(65536)
            if not chunk:
                return
            await ws.send(tx.seal(b"\x01" + chunk))   # 0x01 = STREAM

    try:
        await asyncio.gather(uplink(), downlink())
    except websockets.ConnectionClosed:
        pass
    finally:
        for p in (up, down):
            if p.returncode is None:
                p.terminate()
        _active -= 1
        print(f"[conduit] {flow}: close", file=sys.stderr, flush=True)


async def main():
    host, _, port = os.environ.get("CONDUIT_BIND", "0.0.0.0:8765").partition(":")
    async with websockets.serve(handler, host, int(port),
                                ping_interval=20, ping_timeout=20, max_size=MAX_SIZE):
        print(f"[conduit] switchboard on {host}:{port} -> {PREFIX}/<flow> @ {BROKER}",
              file=sys.stderr, flush=True)
        await asyncio.Future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
