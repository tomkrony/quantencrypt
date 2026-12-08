"""Hybrid post-quantum key exchange — ML-KEM + X25519.

This is the Phase 2 replacement for the BB84-derived key in the demo
path. The pattern, recommended by NIST and by the major standards
bodies for the transition period, is:

1. **ML-KEM-768** (FIPS 203) encapsulation gives a 32-byte shared
   secret that is believed safe against quantum attackers.
2. **X25519** (RFC 7748) Diffie-Hellman gives a 32-byte shared secret
   that is safe against classical attackers.
3. The two shared secrets are combined with **HKDF-SHA256** into a
   single 256-bit AES key. The combination is a standard KDF over
   the concatenation of both secrets — if either component stays
   secure, the combined key stays secure. (This is the same idea as
   the hybrid designs in TLS 1.3 / X-Wing / the NIST hybrid
   guidance: never rely on the new algorithm alone while it is
   young, and never rely on the classical algorithm alone once
   quantum computers arrive.)
4. The data itself is encrypted with **AES-256-GCM** via
   :mod:`quantencrypt.hybrid`.

Nothing here is a custom cryptographic primitive: ML-KEM comes from
liboqs (see :mod:`quantencrypt.pq`), X25519 / HKDF / AES-GCM come
from the ``cryptography`` package.

If liboqs is not installed, the hybrid functions raise
:class:`quantencrypt.pq.PQBackendUnavailable`. There is a separate,
explicitly labelled classical-only path
(:func:`seal_classical_only`) for environments without liboqs — it
uses X25519 alone and its envelopes say so, so nobody mistakes it
for post-quantum.

Envelope format
---------------
``seal`` returns a JSON object (UTF-8, base64 fields) — a standard
encoding, not a home-grown binary format:

.. code-block:: json

    {
      "version": 1,
      "mode": "hybrid-mlkem768-x25519",
      "kem_algorithm": "ML-KEM-768",
      "kem_ciphertext": "<base64>",
      "x25519_ephemeral_public": "<base64>",
      "nonce": "<base64>",
      "ciphertext": "<base64>"
    }

The ``ciphertext`` field is the AES-256-GCM output
(``ciphertext || tag``) for the given nonce; the nonce is stored
alongside it, exactly as in :func:`quantencrypt.hybrid.encrypt`.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .hybrid import decrypt, encrypt
from .pq import (
    ML_KEM_DEFAULT,
    PQBackendUnavailable,
    get_backend,
)

#: HKDF info string binding the derived key to this construction.
#: Changing the construction means changing this string.
HKDF_INFO = b"quantencrypt-hybrid-v1"
#: Envelope version — bump if the JSON format changes.
ENVELOPE_VERSION = 1
MODE_HYBRID = "hybrid-mlkem768-x25519"
MODE_CLASSICAL_ONLY = "classical-only-x25519"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def combine_shared_secrets(
    pq_shared_secret: bytes,
    x25519_shared_secret: bytes,
    info: bytes = HKDF_INFO,
) -> bytes:
    """Combine two shared secrets into one 256-bit AES key.

    HKDF-SHA256 over ``pq_shared_secret || x25519_shared_secret``.
    The order is fixed (PQ first, classical second) and the info
    string binds the output to this construction, so a key derived
    here cannot be confused with a key from a different scheme.
    Both inputs must be non-empty; either one alone being secret
    keeps the output secret.
    """
    if not pq_shared_secret or not x25519_shared_secret:
        raise ValueError("both shared secrets must be non-empty")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(pq_shared_secret + x25519_shared_secret)


def derive_classical_key(x25519_shared_secret: bytes) -> bytes:
    """Derive a 256-bit AES key from an X25519 secret alone.

    Used only by the explicitly classical-only path. Same HKDF
    construction, different info string, so a classical-only key
    can never collide with a hybrid key.
    """
    if not x25519_shared_secret:
        raise ValueError("shared secret must be non-empty")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"quantencrypt-classical-only-v1",
    ).derive(x25519_shared_secret)


@dataclass
class HybridEnvelope:
    """A sealed message: hybrid KEM material + AES-GCM ciphertext.

    ``mode`` is either :data:`MODE_HYBRID` (ML-KEM + X25519) or
    :data:`MODE_CLASSICAL_ONLY` (X25519 alone — only used when
    liboqs is unavailable, and labelled as such).
    """

    mode: str
    kem_algorithm: str | None
    kem_ciphertext: bytes | None
    x25519_ephemeral_public: bytes
    nonce: bytes
    ciphertext: bytes

    def to_json(self) -> str:
        doc: dict[str, str | int | None] = {
            "version": ENVELOPE_VERSION,
            "mode": self.mode,
            "kem_algorithm": self.kem_algorithm,
            "kem_ciphertext": _b64(self.kem_ciphertext)
            if self.kem_ciphertext is not None
            else None,
            "x25519_ephemeral_public": _b64(self.x25519_ephemeral_public),
            "nonce": _b64(self.nonce),
            "ciphertext": _b64(self.ciphertext),
        }
        return json.dumps(doc, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "HybridEnvelope":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"not a valid envelope: {exc}") from exc
        if doc.get("version") != ENVELOPE_VERSION:
            raise ValueError(
                f"unsupported envelope version: {doc.get('version')!r}"
            )
        if doc.get("mode") not in (MODE_HYBRID, MODE_CLASSICAL_ONLY):
            raise ValueError(f"unsupported envelope mode: {doc.get('mode')!r}")
        kem_ct = doc.get("kem_ciphertext")
        return cls(
            mode=doc["mode"],
            kem_algorithm=doc.get("kem_algorithm"),
            kem_ciphertext=_unb64(kem_ct) if kem_ct is not None else None,
            x25519_ephemeral_public=_unb64(doc["x25519_ephemeral_public"]),
            nonce=_unb64(doc["nonce"]),
            ciphertext=_unb64(doc["ciphertext"]),
        )


def _x25519_keypair() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return private, public


def seal(
    plaintext: bytes | str,
    recipient_kem_public_key: bytes,
    recipient_x25519_public_key: bytes,
    kem_algorithm: str = ML_KEM_DEFAULT,
) -> HybridEnvelope:
    """Seal ``plaintext`` for a recipient (hybrid ML-KEM + X25519).

    Args:
        plaintext: Message bytes (or ``str``, encoded as UTF-8).
        recipient_kem_public_key: The recipient's ML-KEM public key.
        recipient_x25519_public_key: The recipient's raw 32-byte
            X25519 public key.
        kem_algorithm: ML-KEM parameter set, default ML-KEM-768.

    Returns:
        A :class:`HybridEnvelope` the recipient can open with
        :func:`open_envelope`.

    Raises :class:`quantencrypt.pq.PQBackendUnavailable` if liboqs
    is not installed — use :func:`seal_classical_only` instead if
    you explicitly want the classical-only path.
    """
    backend = get_backend()
    kem_ct, pq_ss = backend.kem_encaps(
        recipient_kem_public_key, algorithm=kem_algorithm
    )
    ephemeral_private, ephemeral_public = _x25519_keypair()
    x25519_ss = ephemeral_private.exchange(
        X25519PublicKey.from_public_bytes(recipient_x25519_public_key)
    )
    aes_key = combine_shared_secrets(pq_ss, x25519_ss)
    blob = encrypt(aes_key, plaintext)
    nonce, ciphertext = blob[:12], blob[12:]
    return HybridEnvelope(
        mode=MODE_HYBRID,
        kem_algorithm=kem_algorithm,
        kem_ciphertext=kem_ct,
        x25519_ephemeral_public=ephemeral_public,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def open_envelope(
    envelope: HybridEnvelope,
    recipient_kem_secret_key: bytes | None,
    recipient_x25519_secret_key: bytes,
    kem_algorithm: str = ML_KEM_DEFAULT,
) -> bytes:
    """Open a :class:`HybridEnvelope` sealed with :func:`seal`.

    For a hybrid envelope, ``recipient_kem_secret_key`` is required
    and liboqs must be installed. For a classical-only envelope it
    must be ``None`` (the envelope carries no KEM ciphertext).

    Raises an exception from the ``cryptography`` package if the
    key is wrong or the ciphertext was tampered with. Note that a
    tampered KEM ciphertext does not raise here — ML-KEM decaps
    yields a different shared secret, and the AES-GCM
    authentication then fails, which is the detectable outcome.
    """
    if envelope.mode == MODE_CLASSICAL_ONLY:
        if recipient_kem_secret_key is not None or envelope.kem_ciphertext is not None:
            raise ValueError("classical-only envelope must not carry KEM material")
        x25519_private = X25519PrivateKey.from_private_bytes(
            recipient_x25519_secret_key
        )
        x25519_ss = x25519_private.exchange(
            X25519PublicKey.from_public_bytes(envelope.x25519_ephemeral_public)
        )
        aes_key = derive_classical_key(x25519_ss)
        return decrypt(aes_key, envelope.nonce + envelope.ciphertext)

    if envelope.mode != MODE_HYBRID:
        raise ValueError(f"unsupported envelope mode: {envelope.mode!r}")
    if recipient_kem_secret_key is None or envelope.kem_ciphertext is None:
        raise ValueError("hybrid envelope requires a KEM secret key and ciphertext")
    backend = get_backend()
    pq_ss = backend.kem_decaps(
        envelope.kem_ciphertext,
        recipient_kem_secret_key,
        algorithm=envelope.kem_algorithm or kem_algorithm,
    )
    x25519_private = X25519PrivateKey.from_private_bytes(
        recipient_x25519_secret_key
    )
    x25519_ss = x25519_private.exchange(
        X25519PublicKey.from_public_bytes(envelope.x25519_ephemeral_public)
    )
    aes_key = combine_shared_secrets(pq_ss, x25519_ss)
    return decrypt(aes_key, envelope.nonce + envelope.ciphertext)


def seal_classical_only(
    plaintext: bytes | str,
    recipient_x25519_public_key: bytes,
) -> HybridEnvelope:
    """Seal ``plaintext`` with X25519 alone — classical only.

    This is the fallback for environments where liboqs is not
    installed. The envelope's mode says
    ``classical-only-x25519``; it is **not** post-quantum and must
    never be presented as such. Use :func:`seal` whenever liboqs
    is available.
    """
    ephemeral_private, ephemeral_public = _x25519_keypair()
    x25519_ss = ephemeral_private.exchange(
        X25519PublicKey.from_public_bytes(recipient_x25519_public_key)
    )
    aes_key = derive_classical_key(x25519_ss)
    blob = encrypt(aes_key, plaintext)
    nonce, ciphertext = blob[:12], blob[12:]
    return HybridEnvelope(
        mode=MODE_CLASSICAL_ONLY,
        kem_algorithm=None,
        kem_ciphertext=None,
        x25519_ephemeral_public=ephemeral_public,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def x25519_public_from_private(private_bytes: bytes) -> bytes:
    """Raw 32-byte X25519 public key for a 32-byte private key."""
    return (
        X25519PrivateKey.from_private_bytes(private_bytes)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def x25519_private_to_bytes(private_key: X25519PrivateKey) -> bytes:
    """Raw 32-byte encoding of an X25519 private key."""
    return private_key.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
