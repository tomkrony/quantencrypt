"""Tests for key management — generation, storage, rotation."""

import os
import stat

import pytest

from quantencrypt.keymgmt import KeyStore
from quantencrypt.pq import backend_available

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)


@needs_pq
def test_generate_and_load_roundtrip(tmp_path):
    store = KeyStore(tmp_path)
    bundle = store.generate("alice")
    assert bundle.has_pq
    assert bundle.kem_algorithm == "ML-KEM-768"
    assert bundle.mldsa_algorithm == "ML-DSA-65"
    assert len(bundle.key_id) == 16
    loaded = store.load("alice")
    assert loaded.kem_public_key == bundle.kem_public_key
    assert loaded.kem_secret_key == bundle.kem_secret_key
    assert loaded.x25519_public_key == bundle.x25519_public_key
    assert loaded.x25519_secret_key == bundle.x25519_secret_key
    assert loaded.mldsa_public_key == bundle.mldsa_public_key
    assert loaded.key_id == bundle.key_id


@needs_pq
def test_secret_files_are_0600(tmp_path):
    store = KeyStore(tmp_path)
    store.generate("alice")
    for name in ("alice.kem.sk", "alice.x25519.sk",
                 "alice.mldsa.sk", "alice.ed25519.sk"):
        mode = stat.S_IMODE(os.stat(tmp_path / name).st_mode)
        assert mode == 0o600, f"{name} has mode {mode:03o}"


@needs_pq
def test_load_refuses_loose_secret_permissions(tmp_path):
    store = KeyStore(tmp_path)
    store.generate("alice")
    os.chmod(tmp_path / "alice.kem.sk", 0o644)
    with pytest.raises(ValueError, match="0600"):
        store.load("alice")


def test_generate_classical_only_without_pq(tmp_path):
    store = KeyStore(tmp_path)
    bundle = store.generate("bob", with_pq=False)
    assert not bundle.has_pq
    assert bundle.kem_public_key is None
    loaded = store.load("bob")
    assert loaded.kem_public_key is None
    # Classical-only bundles can still seal and open.
    envelope = store.seal_for("bob", "classical hello")
    assert store.open_with_grace("bob", envelope) == b"classical hello"


@needs_pq
def test_generate_twice_without_overwrite_fails(tmp_path):
    store = KeyStore(tmp_path)
    store.generate("alice")
    with pytest.raises(ValueError, match="already exists"):
        store.generate("alice")


@needs_pq
def test_load_missing_bundle_fails(tmp_path):
    store = KeyStore(tmp_path)
    with pytest.raises(ValueError, match="no key bundle"):
        store.load("nobody")


@needs_pq
def test_rotate_replaces_current_and_keeps_previous(tmp_path):
    store = KeyStore(tmp_path)
    old = store.generate("alice")
    old_envelope = store.seal_for("alice", "sealed before rotation")
    new = store.rotate("alice")
    assert new.key_id != old.key_id
    assert store.has_previous("alice")
    previous = store.load("alice", previous=True)
    assert previous.key_id == old.key_id
    # New keys seal and open.
    assert store.open_with_grace(
        "alice", store.seal_for("alice", "sealed after rotation")
    ) == b"sealed after rotation"
    # Old envelope still opens via the grace period.
    assert store.open_with_grace("alice", old_envelope) \
        == b"sealed before rotation"


@needs_pq
def test_list_names(tmp_path):
    store = KeyStore(tmp_path)
    store.generate("alice")
    store.generate("bob")
    assert store.list_names() == ["alice", "bob"]
    store.rotate("alice")
    assert store.list_names() == ["alice", "bob"]
