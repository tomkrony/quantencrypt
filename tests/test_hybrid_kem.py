"""Tests for the hybrid ML-KEM + X25519 key exchange.

The hybrid round-trip tests need liboqs and are skipped without
it. Everything about the *combination* (HKDF derivation, envelope
format, the classical-only path) is tested without liboqs, so the
plumbing is covered either way.
"""

import pytest

from quantencrypt.hybrid_kem import (
    MODE_CLASSICAL_ONLY,
    MODE_HYBRID,
    HybridEnvelope,
    combine_shared_secrets,
    derive_classical_key,
    open_envelope,
    seal,
    seal_classical_only,
)
from quantencrypt.pq import backend_available, get_backend

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)


def _x25519_pair():
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
    )

    private = X25519PrivateKey.generate()
    return (
        private.public_key().public_bytes_raw(),
        private.private_bytes_raw(),
    )


def test_combine_is_deterministic():
    k1 = combine_shared_secrets(b"a" * 32, b"b" * 32)
    k2 = combine_shared_secrets(b"a" * 32, b"b" * 32)
    assert k1 == k2 and len(k1) == 32


def test_combine_changes_with_either_input():
    base = combine_shared_secrets(b"a" * 32, b"b" * 32)
    assert combine_shared_secrets(b"A" * 32, b"b" * 32) != base
    assert combine_shared_secrets(b"a" * 32, b"B" * 32) != base


def test_combine_order_matters():
    assert combine_shared_secrets(b"a" * 32, b"b" * 32) != \
        combine_shared_secrets(b"b" * 32, b"a" * 32)


def test_combine_rejects_empty_input():
    with pytest.raises(ValueError):
        combine_shared_secrets(b"", b"b" * 32)
    with pytest.raises(ValueError):
        combine_shared_secrets(b"a" * 32, b"")


def test_classical_key_differs_from_hybrid_key():
    assert derive_classical_key(b"b" * 32) != \
        combine_shared_secrets(b"a" * 32, b"b" * 32)


def test_classical_only_roundtrip():
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal_classical_only("hello classical", recipient_pk)
    assert envelope.mode == MODE_CLASSICAL_ONLY
    assert envelope.kem_ciphertext is None
    assert open_envelope(envelope, None, recipient_sk) == b"hello classical"


def test_classical_only_wrong_key_fails():
    recipient_pk, _ = _x25519_pair()
    _, other_sk = _x25519_pair()
    envelope = seal_classical_only("hello", recipient_pk)
    with pytest.raises(Exception):
        open_envelope(envelope, None, other_sk)


def test_classical_only_tampered_ciphertext_fails():
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal_classical_only("hello", recipient_pk)
    tampered = HybridEnvelope(
        mode=envelope.mode,
        kem_algorithm=None,
        kem_ciphertext=None,
        x25519_ephemeral_public=envelope.x25519_ephemeral_public,
        nonce=envelope.nonce,
        ciphertext=bytes(bytearray(envelope.ciphertext[:-1])
                         + bytes([envelope.ciphertext[-1] ^ 1])),
    )
    with pytest.raises(Exception):
        open_envelope(tampered, None, recipient_sk)


def test_envelope_json_roundtrip():
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal_classical_only("json round-trip", recipient_pk)
    restored = HybridEnvelope.from_json(envelope.to_json())
    assert restored.mode == envelope.mode
    assert restored.ciphertext == envelope.ciphertext
    assert restored.x25519_ephemeral_public == envelope.x25519_ephemeral_public
    assert open_envelope(restored, None, recipient_sk) == b"json round-trip"


def test_envelope_rejects_bad_version_and_mode():
    recipient_pk, _ = _x25519_pair()
    envelope = seal_classical_only("x", recipient_pk)
    doc = envelope.to_json().replace('"version": 1', '"version": 99')
    with pytest.raises(ValueError):
        HybridEnvelope.from_json(doc)
    doc = envelope.to_json().replace(
        MODE_CLASSICAL_ONLY, "something-else")
    with pytest.raises(ValueError):
        HybridEnvelope.from_json(doc)
    with pytest.raises(ValueError):
        HybridEnvelope.from_json("not json at all")


@needs_pq
def test_hybrid_roundtrip():
    backend = get_backend()
    kem_pk, kem_sk = backend.kem_keypair()
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal("hello hybrid", kem_pk, recipient_pk)
    assert envelope.mode == MODE_HYBRID
    assert envelope.kem_algorithm == "ML-KEM-768"
    assert len(envelope.kem_ciphertext) == 1088
    assert open_envelope(envelope, kem_sk, recipient_sk) == b"hello hybrid"


@needs_pq
def test_hybrid_json_roundtrip():
    backend = get_backend()
    kem_pk, kem_sk = backend.kem_keypair()
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal("json hybrid", kem_pk, recipient_pk)
    restored = HybridEnvelope.from_json(envelope.to_json())
    assert open_envelope(restored, kem_sk, recipient_sk) == b"json hybrid"


@needs_pq
def test_hybrid_tampered_kem_ciphertext_fails_to_open():
    # Tampering with the KEM ciphertext changes the shared secret
    # (implicit rejection), so AES-GCM authentication fails.
    backend = get_backend()
    kem_pk, kem_sk = backend.kem_keypair()
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal("hello", kem_pk, recipient_pk)
    tampered_ct = bytearray(envelope.kem_ciphertext)
    tampered_ct[0] ^= 1
    tampered = HybridEnvelope(
        mode=envelope.mode,
        kem_algorithm=envelope.kem_algorithm,
        kem_ciphertext=bytes(tampered_ct),
        x25519_ephemeral_public=envelope.x25519_ephemeral_public,
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
    )
    with pytest.raises(Exception):
        open_envelope(tampered, kem_sk, recipient_sk)


@needs_pq
def test_hybrid_wrong_kem_key_fails():
    backend = get_backend()
    kem_pk, _ = backend.kem_keypair()
    _, other_kem_sk = backend.kem_keypair()
    recipient_pk, recipient_sk = _x25519_pair()
    envelope = seal("hello", kem_pk, recipient_pk)
    with pytest.raises(Exception):
        open_envelope(envelope, other_kem_sk, recipient_sk)


@needs_pq
def test_hybrid_wrong_x25519_key_fails():
    backend = get_backend()
    kem_pk, kem_sk = backend.kem_keypair()
    recipient_pk, _ = _x25519_pair()
    _, other_sk = _x25519_pair()
    envelope = seal("hello", kem_pk, recipient_pk)
    with pytest.raises(Exception):
        open_envelope(envelope, kem_sk, other_sk)
