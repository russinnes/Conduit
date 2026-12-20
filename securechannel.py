"""End-to-end secure channel for the WebSocket bridge.

Per connection, both ends run an authenticated ephemeral X25519 handshake:
  - each side makes a throwaway X25519 keypair and sends only the PUBLIC half
  - ECDH gives a shared secret an eavesdropper (incl. a TLS-terminating CDN)
    cannot compute, because the private halves never leave either box
  - the pre-shared key (PSK) is mixed into the KDF, so only holders of the PSK
    derive the real session keys -> that authenticates the exchange and stops
    an active man-in-the-middle, who can do the ECDH but can't derive the keys
  - the ephemeral private keys are discarded when the connection ends, so a
    later PSK leak can't decrypt past captures  (forward secrecy)

Each direction gets its own key; each message uses a counter nonce. Because a
fresh key is derived every connection, restarting counters at 0 is safe.

NOTE ON PROVENANCE: this composes vetted primitives (X25519, HKDF-SHA256,
ChaCha20-Poly1305) from `cryptography` in a Noise-NNpsk-style pattern. It is a
careful construction, not a formally verified one. If you want a spec-backed
handshake, swap this module for the `noiseprotocol` library (pattern XXpsk2);
the bridge above it does not change. And if you ever just want the outcome with
zero custom crypto, running a plaintext bridge inside WireGuard/Tailscale gets
you forward-secret, audited transport for free.
"""
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

_PROTO = b"ws-bridge/secure-channel/v1"
_CONFIRM = b"\x00handshake-ok"


class Cipher:
    """One direction. AEAD with a monotonic counter nonce."""

    def __init__(self, key: bytes):
        self._aead = ChaCha20Poly1305(key)
        self._ctr = 0

    def _nonce(self) -> bytes:
        n = self._ctr.to_bytes(12, "big")
        self._ctr += 1
        return n

    def seal(self, plaintext: bytes) -> bytes:
        return self._aead.encrypt(self._nonce(), plaintext, None)

    def open(self, ciphertext: bytes) -> bytes:
        return self._aead.decrypt(self._nonce(), ciphertext, None)


async def handshake(ws, psk: bytes, initiator: bool):
    """Run the handshake over an open websocket. Returns (tx, rx) Ciphers.

    Raises on a bad peer key or a failed key confirmation (wrong PSK / MITM).
    """
    eph = X25519PrivateKey.generate()
    my_pub = eph.public_key().public_bytes_raw()

    if initiator:
        await ws.send(my_pub)
        peer_pub = await ws.recv()
    else:
        peer_pub = await ws.recv()
        await ws.send(my_pub)

    peer_pub = bytes(peer_pub)
    if len(peer_pub) != 32:
        raise ValueError("bad handshake: peer key wrong length")

    shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_pub))

    # Bind both public keys into the transcript so both ends agree on context.
    c_pub, s_pub = (my_pub, peer_pub) if initiator else (peer_pub, my_pub)
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=psk,                       # PSK as salt -> implicit authentication
        info=_PROTO + c_pub + s_pub,
    ).derive(shared)
    k_c2s, k_s2c = okm[:32], okm[64 - 32:]

    if initiator:
        tx, rx = Cipher(k_c2s), Cipher(k_s2c)
    else:
        tx, rx = Cipher(k_s2c), Cipher(k_c2s)

    # Explicit key confirmation: a wrong PSK makes decrypt() raise, so the
    # handshake fails fast and clearly instead of producing garbage later.
    if initiator:
        await ws.send(tx.seal(_CONFIRM))
        if rx.open(await ws.recv()) != _CONFIRM:
            raise ValueError("handshake auth failed")
    else:
        if rx.open(await ws.recv()) != _CONFIRM:
            raise ValueError("handshake auth failed")
        await ws.send(tx.seal(_CONFIRM))

    return tx, rx
