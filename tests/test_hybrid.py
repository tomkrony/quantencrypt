"""Tests for hybrid AES-GCM encryption."""

import pytest

from quantencrypt.bb84 import simulate_bb84
from quantencrypt.hybrid import decrypt, derive_key, encrypt, generate_key


def test_roundtrip_bytes_and_str():
    key = generate_key()
    assert decrypt(key, encrypt(key, b"hello")) == b"hello"
    assert decrypt(key, encrypt(key, "hello")) == b"hello"


def test_roundtrip_empty_message():
    key = generate_key()
    assert decrypt(key, encrypt(key, b"")) == b""


def test_wrong_key_fails():
    key = generate_key()
    other = generate_key()
    data = encrypt(key, b"secret")
    with pytest.raises(Exception):
        decrypt(other, data)


def test_tampered_ciphertext_fails():
    key = generate_key()
    data = bytearray(encrypt(key, b"secret"))
    data[-1] ^= 1
    with pytest.raises(Exception):
        decrypt(key, bytes(data))


def test_generate_key_length():
    assert len(generate_key()) == 32


def test_derive_key_is_deterministic():
    bits = [0, 1, 1, 0, 1, 0, 0, 1] * 8
    assert derive_key(bits) == derive_key(bits)
    assert len(derive_key(bits)) == 32


def test_derive_key_from_bb84_roundtrip():
    result = simulate_bb84(n=256, seed=42)
    key = derive_key(result.sifted_key)
    message = b"quantum-safe demo"
    assert decrypt(key, encrypt(key, message)) == message


def test_bad_key_length_raises():
    with pytest.raises(ValueError):
        encrypt(b"short", b"hello")
    with pytest.raises(ValueError):
        decrypt(b"short", b"hello world hello world")
