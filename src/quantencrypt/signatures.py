"""Digital signatures — ML-DSA (post-quantum) and Ed25519 (classical).

Authenticity for quantencrypt: a signature proves who produced a
message or envelope, which key exchange alone does not. Two schemes
are provided:

- **ML-DSA-65** (FIPS 204, formerly Dilithium), via liboqs — the
  post-quantum signature scheme. Use this whenever liboqs is
  installed; see :mod:`quantencrypt.pq`. Requires the liboqs
  backend and raises
  :class:`quantencrypt.pq.PQBackendUnavailable` without it.
- **Ed25519** (RFC 8032), via the ``cryptography`` package — a
  classical signature scheme. It is fast, well-tested, and available
  everywhere, but it is *not* quantum-safe: Shor's algorithm breaks
  it the same way it breaks ECC. It is provided as an interim
  authenticity mechanism for environments without liboqs, and as a
  second, independent signature in hybrid deployments. It must
  never be presented as post-quantum.

Both APIs take and return raw bytes, so keys can be stored with
:mod:`quantencrypt.keymgmt`.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .pq import ML_DSA_DEFAULT, get_backend

ED25519_PUBLIC_KEY_SIZE = 32
ED25519_PRIVATE_KEY_SIZE = 32
ED25519_SIGNATURE_SIZE = 64


# -- ML-DSA (post-quantum, via liboqs) -------------------------------
def mldsa_keypair(
    algorithm: str = ML_DSA_DEFAULT,
) -> tuple[bytes, bytes]:
    """Generate an ML-DSA keypair. Returns ``(public_key, secret_key)``."""
    return get_backend().sig_keypair(algorithm=algorithm)


def mldsa_sign(
    secret_key: bytes, message: bytes, algorithm: str = ML_DSA_DEFAULT
) -> bytes:
    """Sign ``message`` with an ML-DSA secret key."""
    return get_backend().sig_sign(
        secret_key, message, algorithm=algorithm
    )


def mldsa_verify(
    public_key: bytes, message: bytes, signature: bytes,
    algorithm: str = ML_DSA_DEFAULT,
) -> bool:
    """Verify an ML-DSA ``signature`` over ``message``.

    Returns True/False — False for a bad signature, a tampered
    message, or a wrong public key.
    """
    return get_backend().sig_verify(
        public_key, message, signature, algorithm=algorithm
    )


# -- Ed25519 (classical, via ``cryptography``) -----------------------
def ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 keypair. Returns ``(public_key, secret_key)``.

    Both keys are raw 32-byte encodings (RFC 8032).
    """
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    return public, private.private_bytes_raw()


def ed25519_sign(private_key: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a raw 32-byte Ed25519 private key."""
    if len(private_key) != ED25519_PRIVATE_KEY_SIZE:
        raise ValueError("Ed25519 private key must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 ``signature`` over ``message``.

    Returns True/False — False for a bad signature, a tampered
    message, or a wrong public key.
    """
    if len(public_key) != ED25519_PUBLIC_KEY_SIZE:
        raise ValueError("Ed25519 public key must be 32 bytes")
    if len(signature) != ED25519_SIGNATURE_SIZE:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, message
        )
    except InvalidSignature:
        return False
    return True
