"""Tests for signatures — ML-DSA (via liboqs) and Ed25519."""

import pytest

from quantencrypt.pq import backend_available
from quantencrypt.signatures import (
    ed25519_keypair,
    ed25519_sign,
    ed25519_verify,
    mldsa_keypair,
    mldsa_sign,
    mldsa_verify,
)

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)


def test_ed25519_roundtrip():
    pk, sk = ed25519_keypair()
    assert len(pk) == 32 and len(sk) == 32
    sig = ed25519_sign(sk, b"authenticate me")
    assert len(sig) == 64
    assert ed25519_verify(pk, b"authenticate me", sig) is True


def test_ed25519_tampered_message_fails():
    pk, sk = ed25519_keypair()
    sig = ed25519_sign(sk, b"original")
    assert ed25519_verify(pk, b"tampered", sig) is False


def test_ed25519_tampered_signature_fails():
    pk, sk = ed25519_keypair()
    sig = bytearray(ed25519_sign(sk, b"original"))
    sig[0] ^= 1
    assert ed25519_verify(pk, b"original", bytes(sig)) is False


def test_ed25519_wrong_key_fails():
    pk, sk = ed25519_keypair()
    other_pk, _ = ed25519_keypair()
    sig = ed25519_sign(sk, b"original")
    assert ed25519_verify(other_pk, b"original", sig) is False


def test_ed25519_bad_key_size_raises():
    with pytest.raises(ValueError):
        ed25519_sign(b"short", b"msg")
    with pytest.raises(ValueError):
        ed25519_verify(b"short", b"msg", b"x" * 64)


@needs_pq
def test_mldsa_roundtrip():
    pk, sk = mldsa_keypair()
    assert len(pk) == 1952 and len(sk) == 4032
    sig = mldsa_sign(sk, b"authenticate me, post-quantum")
    assert len(sig) <= 3309
    assert mldsa_verify(pk, b"authenticate me, post-quantum", sig) is True


@needs_pq
def test_mldsa_tampered_message_fails():
    pk, sk = mldsa_keypair()
    sig = mldsa_sign(sk, b"original")
    assert mldsa_verify(pk, b"tampered", sig) is False


@needs_pq
def test_mldsa_tampered_signature_fails():
    pk, sk = mldsa_keypair()
    sig = bytearray(mldsa_sign(sk, b"original"))
    sig[-1] ^= 1
    assert mldsa_verify(pk, b"original", bytes(sig)) is False


@needs_pq
def test_mldsa_wrong_key_fails():
    pk, sk = mldsa_keypair()
    other_pk, _ = mldsa_keypair()
    sig = mldsa_sign(sk, b"original")
    assert mldsa_verify(other_pk, b"original", sig) is False
