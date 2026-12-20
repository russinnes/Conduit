#!/usr/bin/env python3
"""Symmetric end-to-end-encrypted WebSocket bridge.

Whatever goes in one end comes out the other, both directions, on one socket.
The two ends run identical data logic; only who-dials-whom differs:

    listener  (behind a reverse proxy on your server):   ROLE=listen
    connector (home server, RPi, laptop):                ROLE=connect

WIRE FORMAT
    Every message is   [1 type byte][payload]   sealed as ONE WebSocket binary
    frame. WebSocket preserves message boundaries, so there is no length prefix
    and no 64 KB cap from framing -- a payload is as big as you let it be
    (MAX_SIZE below). The type byte is *inside* the ciphertext, so even the type
    is hidden from anything in the path.

TYPES (extend freely -- the point is that you define them)
    0x01 STREAM : raw bytes, written to stdout in order  (the stdin<->stdout pipe)
    0x11 FILE   : [2-byte name len][name][bytes]         (an image, a sound, any blob)
    ....        : add your own: JSON, protobuf, sensor frames -- 255 slots

An image or audio clip is just a FILE frame: type-tag it, put the raw bytes in,
and the far-end handler saves (or plays, or decodes) it. The per-type payload
can have any sub-structure you want -- FILE prefixes a filename; a JSON type
might be bare UTF-8; a sensor type might be its own binary header. That's the
"variable framing" idea, one layer down from the type byte.

CONFIG (env)
    ROLE=listen|connect            required
    PSK=...                        required, identical on both ends
    BIND=0.0.0.0:8765              listen: bind address
    URL=wss://host/secret/path     connect: endpoint
    TOKEN=...                      optional bearer (connect sends, listen checks)
    PIPE_STDIN=1|0                 pipe local stdin as STREAM (default: on for
                                   connect, off for listen)
    SEND_FILE=/path                connect: also send this file once as a FILE frame
    RELINK_SECS=0                  connect: reconnect every N secs for fresh keys
                                   (0 = only on drop). Each relink = new ECDH =
                                   past traffic stays sealed even if PSK later leaks.
"""
import asyncio
import os
import pathlib
import sys

import websockets

import securechannel

T_STREAM = 0x01
T_FILE = 0x11

MAX_SIZE = 64 * 1024 * 1024  # biggest single frame; raise if you send huge blobs
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

PSK = os.environ["PSK"].encode()
TOKEN = os.environ.get("TOKEN", "")
SEND_FILE = os.environ.get("SEND_FILE", "")


# ---- inbound handlers: what to DO with each type that arrives -----------------

def _h_stream(payload: bytes):
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()


def _h_file(payload: bytes):
    nlen = int.from_bytes(payload[:2], "big")
    name = payload[2:2 + nlen].decode("utf-8", "replace")
    data = payload[2 + nlen:]
    safe = os.path.basename(name) or "unnamed.bin"
    outdir = pathlib.Path("incoming")
    outdir.mkdir(exist_ok=True)
    (outdir / safe).write_bytes(data)
    print(f"[bridge] received {safe} ({len(data)} bytes)", file=sys.stderr, flush=True)


HANDLERS = {T_STREAM: _h_stream, T_FILE: _h_file}


# ---- outbound: where local data to SEND comes from ---------------------------

async def outbound_source(outbound: "asyncio.Queue", pipe_stdin: bool):
    if SEND_FILE:
        data = pathlib.Path(SEND_FILE).read_bytes()
        name = os.path.basename(SEND_FILE).encode()
        await outbound.put((T_FILE, len(name).to_bytes(2, "big") + name + data))
    if not pipe_stdin:
        await asyncio.Future()           # idle forever; receiver still runs
        return
    loop = asyncio.get_running_loop()
    while True:
        chunk = await loop.run_in_executor(None, sys.stdin.buffer.read1, 65536)
        if not chunk:
            await outbound.put(None)     # stdin EOF -> close the socket
            return
        await outbound.put((T_STREAM, chunk))


# ---- the shared pump: identical on both ends ---------------------------------

async def pump(ws, tx, rx, outbound: "asyncio.Queue"):
    async def sender():
        while True:
            item = await outbound.get()
            if item is None:
                await ws.close()
                return
            typ, payload = item
            await ws.send(tx.seal(bytes([typ]) + payload))

    async def receiver():
        async for msg in ws:
            data = rx.open(msg)
            handler = HANDLERS.get(data[0])
            if handler:
                handler(data[1:])        # unknown types are silently dropped

    await asyncio.gather(sender(), receiver())


# ---- roles -------------------------------------------------------------------

async def run_listen():
    host, _, port = os.environ.get("BIND", "0.0.0.0:8765").partition(":")
    pipe_stdin = os.environ.get("PIPE_STDIN", "0") == "1"

    async def handler(ws):   # websockets >=14: (ws); <14 use (ws, path)
        if TOKEN and ws.request.headers.get("authorization") != f"Bearer {TOKEN}":
            return
        try:
            tx, rx = await securechannel.handshake(ws, PSK, initiator=False)
        except Exception as e:  # noqa: BLE001
            print(f"[bridge] handshake failed: {e}", file=sys.stderr, flush=True)
            return
        outbound: asyncio.Queue = asyncio.Queue(maxsize=1024)
        src = asyncio.create_task(outbound_source(outbound, pipe_stdin))
        try:
            await pump(ws, tx, rx, outbound)
        except websockets.ConnectionClosed:
            pass
        finally:
            src.cancel()

    async with websockets.serve(handler, host, int(port),
                                ping_interval=20, ping_timeout=20,
                                max_size=MAX_SIZE):
        print(f"[bridge] listening on {host}:{port}", file=sys.stderr, flush=True)
        await asyncio.Future()


async def run_connect():
    url = os.environ["URL"]
    pipe_stdin = os.environ.get("PIPE_STDIN", "1") == "1"
    relink = int(os.environ.get("RELINK_SECS", "0"))
    headers = {"User-Agent": UA}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"

    backoff = 1.0
    while True:
        try:
            async with websockets.connect(
                url, additional_headers=headers,   # <14: extra_headers
                ping_interval=20, ping_timeout=20, max_size=MAX_SIZE,
            ) as ws:
                tx, rx = await securechannel.handshake(ws, PSK, initiator=True)
                backoff = 1.0
                outbound: asyncio.Queue = asyncio.Queue(maxsize=1024)
                src = asyncio.create_task(outbound_source(outbound, pipe_stdin))
                try:
                    if relink > 0:
                        await asyncio.wait_for(pump(ws, tx, rx, outbound), relink)
                    else:
                        await pump(ws, tx, rx, outbound)
                    return                       # clean exit on stdin EOF
                except asyncio.TimeoutError:
                    pass                         # relink -> reconnect, fresh keys
                finally:
                    src.cancel()
        except Exception as e:  # noqa: BLE001
            print(f"[bridge] reconnecting: {e}", file=sys.stderr, flush=True)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)


def main():
    role = os.environ.get("ROLE", "")
    if role == "listen":
        asyncio.run(run_listen())
    elif role == "connect":
        asyncio.run(run_connect())
    else:
        sys.exit("set ROLE=listen or ROLE=connect")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
