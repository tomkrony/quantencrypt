"""Hybrid encryption — AES-256-GCM, with a key from a key exchange.

Hybrid pattern: the *key* comes from a key exchange, and the *data*
is encrypted with a standard, vetted authenticated cipher —
AES-256-GCM. No custom cipher is used.

The key can come from the real post-quantum exchange
(:mod:`quantencrypt.hybrid_kem`, ML-KEM + X25519 via liboqs), from a
fresh random key (:func:`generate_key`), or — for teaching only —
from the BB84 simulation (:func:`derive_key`). The BB84 path is a
demo-grade derivation, not a production KDF.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# AES-GCM nonce size (96 bits, as recommended for AES-GCM).
_NONCE_SIZE = 12
_KEY_SIZE = 32  # 256 bits


def generate_key() -> bytes:
    """Generate a fresh random 256-bit AES key."""
    return os.urandom(_KEY_SIZE)


def derive_key(sifted_bits: list[int]) -> bytes:
    """Derive a 256-bit AES key from BB84 sifted key bits.

    The bits are hashed with SHA-256. This is a demo-grade key
    derivation function — a production system would use a proper KDF
    (e.g. HKDF) plus error correction and privacy amplification on
    the sifted key first (see ROADMAP.md, Phase 3).
    """
    bit_string = "".join(str(b) for b in sifted_bits).encode("ascii")
    return hashlib.sha256(bit_string).digest()


def encrypt(key: bytes, plaintext: bytes | str) -> bytes:
    """Encrypt ``plaintext`` with AES-256-GCM.

    Returns ``nonce || ciphertext || tag`` as a single byte string,
    so :func:`decrypt` can recover the nonce from the front.
    """
    if len(key) != _KEY_SIZE:
        raise ValueError("key must be 32 bytes (AES-256)")
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    nonce = os.urandom(_NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key: bytes, data: bytes) -> bytes:
    """Decrypt data produced by :func:`encrypt`.

    Raises an exception from the ``cryptography`` package if the key
    is wrong or the data was tampered with (authentication failure).
    """
    if len(key) != _KEY_SIZE:
        raise ValueError("key must be 32 bytes (AES-256)")
    if len(data) < _NONCE_SIZE:
        raise ValueError("ciphertext too short")
    nonce, ciphertext = data[:_NONCE_SIZE], data[_NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)
