"""Key management — generation, storage, and rotation.

A :class:`KeyStore` keeps one named key bundle per identity in a
directory on disk:

- ``<name>.kem.pk`` / ``<name>.kem.sk`` — ML-KEM public / secret key
  (raw bytes, FIPS 203 sizes).
- ``<name>.x25519.pk`` / ``<name>.x25519.sk`` — X25519 public /
  secret key (raw 32-byte encodings).
- ``<name>.mldsa.pk`` / ``<name>.mldsa.sk`` — ML-DSA public /
  secret key (raw bytes, FIPS 204 sizes).
- ``<name>.meta.json`` — algorithm names, key id, creation time.

Rotation (:meth:`KeyStore.rotate`) moves the current bundle aside
as ``<name>.previous.*`` and generates a fresh current bundle.
Envelopes sealed to the old keys can still be opened during the
grace period via :meth:`KeyStore.open_with_grace`, which tries the
current bundle first and the previous bundle second. After the
grace period, delete the ``.previous.*`` files.

Secret-key files are written with mode ``0600`` (owner read/write
only) and loading refuses secret files that are readable by anyone
else on POSIX systems. That is the minimum for files on disk — see
``docs/key-management.md`` for the full storage guidance (OS
keychain / KMS / HSM for anything beyond a demo, never commit keys,
separate keys per environment).

The post-quantum parts require liboqs (see
:mod:`quantencrypt.pq`). A bundle can also be generated with
``with_pq=False`` for environments without liboqs; such a bundle
has no KEM / ML-DSA keys and can only do the classical-only path,
and its metadata says so.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from .hybrid_kem import (
    MODE_CLASSICAL_ONLY,
    HybridEnvelope,
    open_envelope,
    seal,
    seal_classical_only,
    x25519_private_to_bytes,
)
from .pq import ML_DSA_DEFAULT, ML_KEM_DEFAULT, get_backend
from .signatures import ed25519_keypair, mldsa_keypair

_META_SUFFIX = ".meta.json"


@dataclass
class KeyPairBundle:
    """One identity's keys, as loaded from a :class:`KeyStore`."""

    name: str
    kem_algorithm: str | None
    kem_public_key: bytes | None
    kem_secret_key: bytes | None
    x25519_public_key: bytes
    x25519_secret_key: bytes
    mldsa_algorithm: str | None
    mldsa_public_key: bytes | None
    mldsa_secret_key: bytes | None
    ed25519_public_key: bytes
    ed25519_secret_key: bytes
    key_id: str
    created_at: str

    @property
    def has_pq(self) -> bool:
        """True if this bundle carries ML-KEM / ML-DSA keys."""
        return self.kem_public_key is not None


def _key_id(*public_keys: bytes) -> str:
    digest = hashlib.sha256(b"".join(public_keys)).hexdigest()
    return digest[:16]


def _write_secret(path: Path, data: bytes) -> None:
    """Write secret bytes with mode 0600, regardless of umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _write_public(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, 0o644)


def _check_secret_permissions(path: Path) -> None:
    """Refuse secret-key files readable by group or others (POSIX)."""
    if os.name != "posix":
        return
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise ValueError(
            f"refusing to load secret key {path}: permissions are "
            f"{mode:03o}, expected 0600 — fix with "
            f"`chmod 600 {path}` (see docs/key-management.md)"
        )


class KeyStore:
    """A directory holding named :class:`KeyPairBundle` files."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    # -- paths -------------------------------------------------------
    def _paths(self, name: str, previous: bool = False) -> dict[str, Path]:
        stem = f"{name}.previous" if previous else name
        d = self.directory
        return {
            "kem_pk": d / f"{stem}.kem.pk",
            "kem_sk": d / f"{stem}.kem.sk",
            "x25519_pk": d / f"{stem}.x25519.pk",
            "x25519_sk": d / f"{stem}.x25519.sk",
            "mldsa_pk": d / f"{stem}.mldsa.pk",
            "mldsa_sk": d / f"{stem}.mldsa.sk",
            "ed25519_pk": d / f"{stem}.ed25519.pk",
            "ed25519_sk": d / f"{stem}.ed25519.sk",
            "meta": d / f"{stem}{_META_SUFFIX}",
        }

    def _exists(self, name: str, previous: bool = False) -> bool:
        return self._paths(name, previous)["meta"].exists()

    # -- generation / loading ---------------------------------------
    def generate(
        self,
        name: str,
        with_pq: bool = True,
        kem_algorithm: str = ML_KEM_DEFAULT,
        mldsa_algorithm: str = ML_DSA_DEFAULT,
        overwrite: bool = False,
    ) -> KeyPairBundle:
        """Generate and store a new bundle called ``name``.

        Raises :class:`quantencrypt.pq.PQBackendUnavailable` if
        ``with_pq`` is True and liboqs is not installed. Raises
        ``ValueError`` if ``name`` already exists and ``overwrite``
        is False.
        """
        if self._exists(name) and not overwrite:
            raise ValueError(
                f"key bundle {name!r} already exists — use rotate() "
                "to replace it, or overwrite=True"
            )
        kem_pk = kem_sk = None
        mldsa_pk = mldsa_sk = None
        if with_pq:
            backend = get_backend()
            kem_pk, kem_sk = backend.kem_keypair(algorithm=kem_algorithm)
            mldsa_pk, mldsa_sk = mldsa_keypair(algorithm=mldsa_algorithm)

        x25519_private = X25519PrivateKey.generate()
        x25519_sk = x25519_private_to_bytes(x25519_private)
        x25519_pk = x25519_private.public_key().public_bytes_raw()
        ed25519_pk, ed25519_sk = ed25519_keypair()

        public_parts = [x25519_pk, ed25519_pk]
        if kem_pk is not None:
            public_parts.insert(0, kem_pk)
        if mldsa_pk is not None:
            public_parts.append(mldsa_pk)
        bundle = KeyPairBundle(
            name=name,
            kem_algorithm=kem_algorithm if with_pq else None,
            kem_public_key=kem_pk,
            kem_secret_key=kem_sk,
            x25519_public_key=x25519_pk,
            x25519_secret_key=x25519_sk,
            mldsa_algorithm=mldsa_algorithm if with_pq else None,
            mldsa_public_key=mldsa_pk,
            mldsa_secret_key=mldsa_sk,
            ed25519_public_key=ed25519_pk,
            ed25519_secret_key=ed25519_sk,
            key_id=_key_id(*public_parts),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._store(bundle, previous=False)
        return bundle

    def _store(self, bundle: KeyPairBundle, previous: bool) -> None:
        paths = self._paths(bundle.name, previous)
        if bundle.kem_public_key is not None:
            _write_public(paths["kem_pk"], bundle.kem_public_key)
            assert bundle.kem_secret_key is not None
            _write_secret(paths["kem_sk"], bundle.kem_secret_key)
        _write_public(paths["x25519_pk"], bundle.x25519_public_key)
        _write_secret(paths["x25519_sk"], bundle.x25519_secret_key)
        if bundle.mldsa_public_key is not None:
            _write_public(paths["mldsa_pk"], bundle.mldsa_public_key)
            assert bundle.mldsa_secret_key is not None
            _write_secret(paths["mldsa_sk"], bundle.mldsa_secret_key)
        _write_public(paths["ed25519_pk"], bundle.ed25519_public_key)
        _write_secret(paths["ed25519_sk"], bundle.ed25519_secret_key)
        meta = {
            "name": bundle.name,
            "key_id": bundle.key_id,
            "created_at": bundle.created_at,
            "kem_algorithm": bundle.kem_algorithm,
            "mldsa_algorithm": bundle.mldsa_algorithm,
            "mode": "hybrid" if bundle.has_pq else MODE_CLASSICAL_ONLY,
            "previous": previous,
        }
        paths["meta"].write_text(json.dumps(meta, indent=2, sort_keys=True))
        os.chmod(paths["meta"], 0o644)

    def load(self, name: str, previous: bool = False) -> KeyPairBundle:
        """Load a bundle, checking secret-file permissions (POSIX)."""
        paths = self._paths(name, previous)
        if not paths["meta"].exists():
            raise ValueError(
                f"no key bundle {name!r}"
                + (" (previous)" if previous else "")
                + f" in {self.directory}"
            )
        meta = json.loads(paths["meta"].read_text())
        for key in ("x25519_sk", "ed25519_sk", "kem_sk", "mldsa_sk"):
            if paths[key].exists():
                _check_secret_permissions(paths[key])

        def _read(key: str) -> bytes | None:
            return paths[key].read_bytes() if paths[key].exists() else None

        return KeyPairBundle(
            name=name,
            kem_algorithm=meta.get("kem_algorithm"),
            kem_public_key=_read("kem_pk"),
            kem_secret_key=_read("kem_sk"),
            x25519_public_key=paths["x25519_pk"].read_bytes(),
            x25519_secret_key=paths["x25519_sk"].read_bytes(),
            mldsa_algorithm=meta.get("mldsa_algorithm"),
            mldsa_public_key=_read("mldsa_pk"),
            mldsa_secret_key=_read("mldsa_sk"),
            ed25519_public_key=paths["ed25519_pk"].read_bytes(),
            ed25519_secret_key=paths["ed25519_sk"].read_bytes(),
            key_id=meta["key_id"],
            created_at=meta["created_at"],
        )

    def list_names(self) -> list[str]:
        """Names of current (non-previous) bundles in the store."""
        names = set()
        for meta_path in self.directory.glob(f"*{_META_SUFFIX}"):
            stem = meta_path.name[: -len(_META_SUFFIX)]
            if not stem.endswith(".previous"):
                names.add(stem)
        return sorted(names)

    # -- rotation -----------------------------------------------------
    def rotate(
        self,
        name: str,
        kem_algorithm: str = ML_KEM_DEFAULT,
        mldsa_algorithm: str = ML_DSA_DEFAULT,
    ) -> KeyPairBundle:
        """Rotate ``name``: current bundle becomes ``previous``.

        The old bundle stays on disk as ``<name>.previous.*`` so
        envelopes sealed to it can still be opened (see
        :meth:`open_with_grace`). Returns the new current bundle.
        Raises ``ValueError`` if ``name`` does not exist.
        """
        current = self.load(name)
        old_paths = self._paths(name, previous=False)
        new_paths = self._paths(name, previous=True)
        for key in old_paths:
            if old_paths[key].exists():
                os.replace(old_paths[key], new_paths[key])
        # The moved metadata says previous=False; fix it.
        meta = json.loads(new_paths["meta"].read_text())
        meta["previous"] = True
        new_paths["meta"].write_text(
            json.dumps(meta, indent=2, sort_keys=True)
        )
        return self.generate(
            name,
            with_pq=current.has_pq,
            kem_algorithm=kem_algorithm,
            mldsa_algorithm=mldsa_algorithm,
            overwrite=True,
        )

    def has_previous(self, name: str) -> bool:
        return self._exists(name, previous=True)

    # -- using bundles -------------------------------------------------
    def seal_for(self, name: str, plaintext: bytes | str) -> HybridEnvelope:
        """Seal ``plaintext`` for the current bundle ``name``."""
        bundle = self.load(name)
        if bundle.has_pq:
            assert bundle.kem_public_key is not None
            return seal(
                plaintext,
                bundle.kem_public_key,
                bundle.x25519_public_key,
                kem_algorithm=bundle.kem_algorithm or ML_KEM_DEFAULT,
            )
        return seal_classical_only(plaintext, bundle.x25519_public_key)

    def open_with_grace(
        self, name: str, envelope: HybridEnvelope
    ) -> bytes:
        """Open ``envelope`` for ``name``, current then previous keys.

        This is what makes rotation safe: messages sealed just
        before a rotation still decrypt afterwards.
        """
        bundle = self.load(name)
        try:
            return open_envelope(
                envelope,
                bundle.kem_secret_key,
                bundle.x25519_secret_key,
            )
        except Exception:
            if not self.has_previous(name):
                raise
        previous = self.load(name, previous=True)
        return open_envelope(
            envelope,
            previous.kem_secret_key,
            previous.x25519_secret_key,
        )
