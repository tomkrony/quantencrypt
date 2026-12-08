"""Tests for the liboqs backend — ML-KEM and ML-DSA.

These tests need a system-installed liboqs (see docs/pqc-status.md).
When liboqs is missing they are skipped, not faked: a skipped test
says "not verified here", which is honest, while a fake backend
would pretend to be real post-quantum cryptography.
"""

import pytest

from quantencrypt.pq import (
    KEM_SIZES,
    ML_DSA_DEFAULT,
    ML_KEM_DEFAULT,
    PQBackendUnavailable,
    SIG_SIZES,
    backend_available,
    get_backend,
)

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)


@needs_pq
def test_kem_algorithms_include_ml_kem():
    backend = get_backend()
    assert ML_KEM_DEFAULT in backend.kem_algorithms()
    assert backend.supports_kem("ML-KEM-512")
    assert backend.supports_kem("ML-KEM-1024")


@needs_pq
def test_sig_algorithms_include_ml_dsa():
    backend = get_backend()
    assert ML_DSA_DEFAULT in backend.sig_algorithms()
    assert backend.supports_sig("ML-DSA-44")
    assert backend.supports_sig("ML-DSA-87")


@needs_pq
def test_kem_sizes_match_fips_203():
    # FIPS 203, Table 2: ML-KEM-768 has a 1184-byte public key,
    # 2400-byte secret key, 1088-byte ciphertext, 32-byte secret.
    sizes = KEM_SIZES["ML-KEM-768"]
    assert sizes == {
        "public_key": 1184,
        "secret_key": 2400,
        "ciphertext": 1088,
        "shared_secret": 32,
        "keypair_seed": 64,
    }
    backend = get_backend()
    pk, sk = backend.kem_keypair()
    ct, ss = backend.kem_encaps(pk)
    assert len(pk) == sizes["public_key"]
    assert len(sk) == sizes["secret_key"]
    assert len(ct) == sizes["ciphertext"]
    assert len(ss) == sizes["shared_secret"]


@needs_pq
def test_kem_roundtrip():
    backend = get_backend()
    pk, sk = backend.kem_keypair()
    ct, ss_enc = backend.kem_encaps(pk)
    ss_dec = backend.kem_decaps(ct, sk)
    assert ss_dec == ss_enc


@needs_pq
def test_kem_roundtrip_all_parameter_sets():
    backend = get_backend()
    for alg in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        pk, sk = backend.kem_keypair(algorithm=alg)
        ct, ss_enc = backend.kem_encaps(pk, algorithm=alg)
        assert backend.kem_decaps(ct, sk, algorithm=alg) == ss_enc


@needs_pq
def test_kem_tampered_ciphertext_gives_different_secret():
    # ML-KEM uses implicit rejection: a tampered ciphertext does
    # not raise — it decapsulates to a *different* shared secret,
    # so the AES-GCM authentication downstream fails.
    backend = get_backend()
    pk, sk = backend.kem_keypair()
    ct, ss_enc = backend.kem_encaps(pk)
    tampered = bytearray(ct)
    tampered[0] ^= 1
    assert backend.kem_decaps(bytes(tampered), sk) != ss_enc


@needs_pq
def test_kem_wrong_secret_key_gives_different_secret():
    backend = get_backend()
    pk, sk = backend.kem_keypair()
    _, other_sk = backend.kem_keypair()
    ct, ss_enc = backend.kem_encaps(pk)
    assert backend.kem_decaps(ct, other_sk) != ss_enc


@needs_pq
def test_kem_keypair_derand_is_deterministic():
    backend = get_backend()
    seed = bytes(range(64))
    pk1, sk1 = backend.kem_keypair_derand(seed)
    pk2, sk2 = backend.kem_keypair_derand(seed)
    assert pk1 == pk2 and sk1 == sk2
    pk3, sk3 = backend.kem_keypair_derand(bytes([7]) * 64)
    assert pk3 != pk1 and sk3 != sk1
    # Derandomised keys work for a real round-trip.
    ct, ss_enc = backend.kem_encaps(pk1)
    assert backend.kem_decaps(ct, sk1) == ss_enc


@needs_pq
def test_kem_bad_key_sizes_raise():
    backend = get_backend()
    with pytest.raises(ValueError):
        backend.kem_encaps(b"too short")
    pk, sk = backend.kem_keypair()
    with pytest.raises(ValueError):
        backend.kem_decaps(b"too short", sk)
    with pytest.raises(ValueError):
        backend.kem_decaps(*backend.kem_encaps(pk)[:1], b"too short")


@needs_pq
def test_sig_sizes_match_fips_204():
    # FIPS 204, Table 2: ML-DSA-65 has a 1952-byte public key,
    # 4032-byte secret key, and signatures up to 3309 bytes.
    sizes = SIG_SIZES["ML-DSA-65"]
    assert sizes == {
        "public_key": 1952,
        "secret_key": 4032,
        "signature": 3309,
    }
    backend = get_backend()
    pk, sk = backend.sig_keypair()
    assert len(pk) == sizes["public_key"]
    assert len(sk) == sizes["secret_key"]
    assert len(backend.sig_sign(sk, b"hello")) <= sizes["signature"]


@needs_pq
def test_sig_roundtrip():
    backend = get_backend()
    pk, sk = backend.sig_keypair()
    message = b"quantencrypt authenticates this"
    sig = backend.sig_sign(sk, message)
    assert backend.sig_verify(pk, message, sig) is True


@needs_pq
def test_sig_tampered_message_fails():
    backend = get_backend()
    pk, sk = backend.sig_keypair()
    sig = backend.sig_sign(sk, b"original")
    assert backend.sig_verify(pk, b"tampered", sig) is False


@needs_pq
def test_sig_tampered_signature_fails():
    backend = get_backend()
    pk, sk = backend.sig_keypair()
    sig = bytearray(backend.sig_sign(sk, b"original"))
    sig[-1] ^= 1
    assert backend.sig_verify(pk, b"original", bytes(sig)) is False


@needs_pq
def test_sig_wrong_key_fails():
    backend = get_backend()
    pk, sk = backend.sig_keypair()
    other_pk, _ = backend.sig_keypair()
    sig = backend.sig_sign(sk, b"original")
    assert backend.sig_verify(other_pk, b"original", sig) is False


def test_backend_unavailable_error_is_informative(monkeypatch):
    # Simulate a machine without liboqs: the error must say what
    # is missing and how to fix it, not fail silently.
    import quantencrypt.pq as pq_module

    monkeypatch.setattr(pq_module, "find_liboqs_path", lambda: None)
    monkeypatch.setattr(pq_module, "_BACKEND", None)
    with pytest.raises(PQBackendUnavailable, match="liboqs"):
        pq_module.get_backend()
