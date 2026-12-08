"""Post-quantum cryptography backend — ML-KEM and ML-DSA via liboqs.

This module talks to the vetted C library `liboqs
<https://github.com/open-quantum-safe/liboqs>`_ (Open Quantum Safe
project) through ``ctypes``. liboqs implements the NIST-standardised
algorithms:

- **ML-KEM** (FIPS 203, formerly Kyber) — key encapsulation.
- **ML-DSA** (FIPS 204, formerly Dilithium) — digital signatures.

No cryptographic primitive is implemented here: every operation is a
call into liboqs. The only things this module adds are buffer
management, the standard FIPS key / ciphertext sizes (taken from
FIPS 203 / FIPS 204 and cross-checked against liboqs's own headers),
and a Python-friendly error type.

Why ``ctypes`` instead of the ``oqs-python`` package?
``oqs-python`` (``liboqs-python`` on PyPI) downloads and builds
liboqs itself at import time by cloning from GitHub, which is not
available in every environment. Loading a system-installed liboqs
directly is the same vetted code with fewer moving parts, and it is
how liboqs is meant to be consumed by other languages. See
``docs/pqc-status.md`` for installation instructions.

If liboqs is not installed, every function here raises
:class:`PQBackendUnavailable` with instructions — nothing silently
falls back to a weaker algorithm. Code that needs to run without
liboqs should catch that error and say so explicitly (see
:mod:`quantencrypt.hybrid_kem`).

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from pathlib import Path

#: Default KEM: ML-KEM-768 (NIST security level 3). A good default
#: for general use: smaller than ML-KEM-1024, stronger than ML-KEM-512.
ML_KEM_DEFAULT = "ML-KEM-768"
#: Default signature scheme: ML-DSA-65 (NIST security level 3).
ML_DSA_DEFAULT = "ML-DSA-65"

#: Key / ciphertext / shared-secret sizes in bytes, from FIPS 203
#: (ML-KEM) and FIPS 204 (ML-DSA). These are standard constants, not
#: implementation details; they match liboqs's
#: ``OQS_KEM_ml_kem_*_length_*`` and ``OQS_SIG_ml_dsa_*_length_*``
#: macros, and ``test_pq.py`` checks them against the library.
KEM_SIZES = {
    "ML-KEM-512": {
        "public_key": 800,
        "secret_key": 1632,
        "ciphertext": 768,
        "shared_secret": 32,
        "keypair_seed": 64,
    },
    "ML-KEM-768": {
        "public_key": 1184,
        "secret_key": 2400,
        "ciphertext": 1088,
        "shared_secret": 32,
        "keypair_seed": 64,
    },
    "ML-KEM-1024": {
        "public_key": 1568,
        "secret_key": 3168,
        "ciphertext": 1568,
        "shared_secret": 32,
        "keypair_seed": 64,
    },
}

SIG_SIZES = {
    "ML-DSA-44": {
        "public_key": 1312,
        "secret_key": 2560,
        "signature": 2420,
    },
    "ML-DSA-65": {
        "public_key": 1952,
        "secret_key": 4032,
        "signature": 3309,
    },
    "ML-DSA-87": {
        "public_key": 2592,
        "secret_key": 4896,
        "signature": 4627,
    },
}

#: Environment variable pointing at the liboqs shared library
#: (e.g. ``QUANTENCRYPT_LIBOQS_PATH=/usr/local/lib/liboqs.so``).
LIBOQS_PATH_ENV = "QUANTENCRYPT_LIBOQS_PATH"

_OQS_SUCCESS = 0


class PQBackendUnavailable(RuntimeError):
    """Raised when the liboqs backend is not available.

    This means liboqs is not installed or not loadable in this
    environment — not that the algorithm failed. See
    ``docs/pqc-status.md`` for how to install liboqs.
    """


def _candidate_library_paths() -> list[str]:
    """Where to look for the liboqs shared library, in order."""
    env_path = os.environ.get(LIBOQS_PATH_ENV)
    candidates: list[str] = []
    if env_path:
        candidates.append(env_path)
    found = ctypes.util.find_library("oqs")
    if found:
        candidates.append(found)
    home = Path.home()
    candidates.extend(
        [
            str(home / ".local" / "lib" / "liboqs.so"),
            str(home / ".local" / "lib" / "liboqs.dylib"),
            "/usr/local/lib/liboqs.so",
            "/usr/local/lib/liboqs.dylib",
            "/usr/lib/liboqs.so",
            "/usr/lib/x86_64-linux-gnu/liboqs.so",
            "/usr/lib/aarch64-linux-gnu/liboqs.so",
            "/opt/homebrew/lib/liboqs.dylib",
            "/opt/homebrew/lib/liboqs.so",
        ]
    )
    return candidates


def find_liboqs_path() -> str | None:
    """Return the path of a loadable liboqs, or ``None``."""
    for path in _candidate_library_paths():
        if path and Path(path).exists():
            try:
                ctypes.CDLL(path)
            except OSError:
                continue
            return path
    return None


def backend_available() -> bool:
    """True if liboqs can be loaded in this environment."""
    return find_liboqs_path() is not None


def _load_liboqs() -> ctypes.CDLL:
    """Load liboqs and declare the C functions we call.

    Raises :class:`PQBackendUnavailable` with installation guidance
    if no usable liboqs is found.
    """
    path = find_liboqs_path()
    if path is None:
        raise PQBackendUnavailable(
            "liboqs is not installed or not loadable in this environment. "
            "Install it to enable ML-KEM / ML-DSA, e.g. by building from "
            "source (see docs/pqc-status.md), or set "
            f"{LIBOQS_PATH_ENV} to the liboqs shared library. "
            "Without liboqs, quantencrypt can only do classical "
            "X25519 key exchange — it will never pretend otherwise."
        )
    lib = ctypes.CDLL(path)

    c_char_p = ctypes.c_char_p
    c_void_p = ctypes.c_void_p
    c_size_t = ctypes.c_size_t
    c_int = ctypes.c_int
    c_uint8_p = ctypes.POINTER(ctypes.c_uint8)
    c_size_t_p = ctypes.POINTER(c_size_t)

    # --- KEM -------------------------------------------------------
    lib.OQS_KEM_new.restype = c_void_p
    lib.OQS_KEM_new.argtypes = [c_char_p]
    lib.OQS_KEM_free.restype = None
    lib.OQS_KEM_free.argtypes = [c_void_p]
    lib.OQS_KEM_keypair.restype = c_int
    lib.OQS_KEM_keypair.argtypes = [c_void_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_keypair_derand.restype = c_int
    lib.OQS_KEM_keypair_derand.argtypes = [c_void_p, c_uint8_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_encaps.restype = c_int
    lib.OQS_KEM_encaps.argtypes = [c_void_p, c_uint8_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_decaps.restype = c_int
    lib.OQS_KEM_decaps.argtypes = [c_void_p, c_uint8_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_alg_count.restype = c_int
    lib.OQS_KEM_alg_count.argtypes = []
    lib.OQS_KEM_alg_identifier.restype = c_char_p
    lib.OQS_KEM_alg_identifier.argtypes = [c_size_t]

    # --- Signatures -------------------------------------------------
    lib.OQS_SIG_new.restype = c_void_p
    lib.OQS_SIG_new.argtypes = [c_char_p]
    lib.OQS_SIG_free.restype = None
    lib.OQS_SIG_free.argtypes = [c_void_p]
    lib.OQS_SIG_keypair.restype = c_int
    lib.OQS_SIG_keypair.argtypes = [c_void_p, c_uint8_p, c_uint8_p]
    lib.OQS_SIG_sign.restype = c_int
    lib.OQS_SIG_sign.argtypes = [
        c_void_p, c_uint8_p, c_size_t_p, c_uint8_p, c_size_t, c_uint8_p,
    ]
    lib.OQS_SIG_verify.restype = c_int
    lib.OQS_SIG_verify.argtypes = [
        c_void_p, c_uint8_p, c_size_t, c_uint8_p, c_size_t, c_uint8_p,
    ]
    lib.OQS_SIG_alg_count.restype = c_int
    lib.OQS_SIG_alg_count.argtypes = []
    lib.OQS_SIG_alg_identifier.restype = c_char_p
    lib.OQS_SIG_alg_identifier.argtypes = [c_size_t]

    return lib


def _check(status: int, what: str) -> None:
    if status != _OQS_SUCCESS:
        raise RuntimeError(f"liboqs failed: {what} returned an error")


def _buf(data: bytes) -> ctypes.Array:
    """A mutable ``uint8`` ctypes buffer initialised from ``data``."""
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


def _empty_buf(size: int) -> ctypes.Array:
    return (ctypes.c_uint8 * size)()


class LibOQSBackend:
    """Thin wrapper around a loaded liboqs shared library.

    One instance per library load; use :func:`get_backend` for the
    shared instance. All key material is plain ``bytes`` — callers
    are responsible for keeping secret keys secret (see
    :mod:`quantencrypt.keymgmt`).
    """

    def __init__(self, lib: ctypes.CDLL | None = None) -> None:
        self._lib = lib if lib is not None else _load_liboqs()

    # -- discovery --------------------------------------------------
    def kem_algorithms(self) -> list[str]:
        """Names of the KEMs this liboqs build enables."""
        lib = self._lib
        return [
            lib.OQS_KEM_alg_identifier(i).decode("ascii")
            for i in range(lib.OQS_KEM_alg_count())
        ]

    def sig_algorithms(self) -> list[str]:
        """Names of the signature schemes this liboqs build enables."""
        lib = self._lib
        return [
            lib.OQS_SIG_alg_identifier(i).decode("ascii")
            for i in range(lib.OQS_SIG_alg_count())
        ]

    def supports_kem(self, algorithm: str = ML_KEM_DEFAULT) -> bool:
        return algorithm in self.kem_algorithms()

    def supports_sig(self, algorithm: str = ML_DSA_DEFAULT) -> bool:
        return algorithm in self.sig_algorithms()

    # -- ML-KEM ------------------------------------------------------
    def kem_keypair(
        self, algorithm: str = ML_KEM_DEFAULT
    ) -> tuple[bytes, bytes]:
        """Generate a KEM keypair. Returns ``(public_key, secret_key)``."""
        sizes = KEM_SIZES[algorithm]
        lib = self._lib
        kem = lib.OQS_KEM_new(algorithm.encode("ascii"))
        if not kem:
            raise ValueError(f"KEM not enabled in this liboqs: {algorithm}")
        try:
            pk = _empty_buf(sizes["public_key"])
            sk = _empty_buf(sizes["secret_key"])
            _check(lib.OQS_KEM_keypair(kem, pk, sk), "OQS_KEM_keypair")
            return bytes(pk), bytes(sk)
        finally:
            lib.OQS_KEM_free(kem)

    def kem_keypair_derand(
        self, seed: bytes, algorithm: str = ML_KEM_DEFAULT
    ) -> tuple[bytes, bytes]:
        """Deterministic KEM keypair from a ``keypair_seed``-sized seed.

        Mainly useful for tests and for reproducing a keypair from a
        stored seed. The seed must be kept as secret as the secret
        key itself.
        """
        sizes = KEM_SIZES[algorithm]
        if len(seed) != sizes["keypair_seed"]:
            raise ValueError(
                f"seed must be {sizes['keypair_seed']} bytes for {algorithm}"
            )
        lib = self._lib
        kem = lib.OQS_KEM_new(algorithm.encode("ascii"))
        if not kem:
            raise ValueError(f"KEM not enabled in this liboqs: {algorithm}")
        try:
            pk = _empty_buf(sizes["public_key"])
            sk = _empty_buf(sizes["secret_key"])
            _check(
                lib.OQS_KEM_keypair_derand(kem, pk, sk, _buf(seed)),
                "OQS_KEM_keypair_derand",
            )
            return bytes(pk), bytes(sk)
        finally:
            lib.OQS_KEM_free(kem)

    def kem_encaps(
        self, public_key: bytes, algorithm: str = ML_KEM_DEFAULT
    ) -> tuple[bytes, bytes]:
        """Encapsulate to ``public_key``.

        Returns ``(ciphertext, shared_secret)``. The shared secret
        is 32 bytes for every ML-KEM parameter set.
        """
        sizes = KEM_SIZES[algorithm]
        if len(public_key) != sizes["public_key"]:
            raise ValueError(
                f"public key must be {sizes['public_key']} bytes "
                f"for {algorithm}"
            )
        lib = self._lib
        kem = lib.OQS_KEM_new(algorithm.encode("ascii"))
        if not kem:
            raise ValueError(f"KEM not enabled in this liboqs: {algorithm}")
        try:
            ct = _empty_buf(sizes["ciphertext"])
            ss = _empty_buf(sizes["shared_secret"])
            _check(
                lib.OQS_KEM_encaps(kem, ct, ss, _buf(public_key)),
                "OQS_KEM_encaps",
            )
            return bytes(ct), bytes(ss)
        finally:
            lib.OQS_KEM_free(kem)

    def kem_decaps(
        self, ciphertext: bytes, secret_key: bytes,
        algorithm: str = ML_KEM_DEFAULT,
    ) -> bytes:
        """Decapsulate ``ciphertext`` with ``secret_key``.

        Returns the 32-byte shared secret. ML-KEM uses implicit
        rejection: a tampered ciphertext or a wrong secret key does
        not raise an error — it yields a *different* shared secret,
        so the resulting decryption fails. Callers must not treat a
        returned secret as proof the ciphertext was genuine.
        """
        sizes = KEM_SIZES[algorithm]
        if len(ciphertext) != sizes["ciphertext"]:
            raise ValueError(
                f"ciphertext must be {sizes['ciphertext']} bytes "
                f"for {algorithm}"
            )
        if len(secret_key) != sizes["secret_key"]:
            raise ValueError(
                f"secret key must be {sizes['secret_key']} bytes "
                f"for {algorithm}"
            )
        lib = self._lib
        kem = lib.OQS_KEM_new(algorithm.encode("ascii"))
        if not kem:
            raise ValueError(f"KEM not enabled in this liboqs: {algorithm}")
        try:
            ss = _empty_buf(sizes["shared_secret"])
            _check(
                lib.OQS_KEM_decaps(kem, ss, _buf(ciphertext), _buf(secret_key)),
                "OQS_KEM_decaps",
            )
            return bytes(ss)
        finally:
            lib.OQS_KEM_free(kem)

    # -- ML-DSA ------------------------------------------------------
    def sig_keypair(
        self, algorithm: str = ML_DSA_DEFAULT
    ) -> tuple[bytes, bytes]:
        """Generate a signature keypair. Returns ``(public_key, secret_key)``."""
        sizes = SIG_SIZES[algorithm]
        lib = self._lib
        sig = lib.OQS_SIG_new(algorithm.encode("ascii"))
        if not sig:
            raise ValueError(
                f"signature scheme not enabled in this liboqs: {algorithm}"
            )
        try:
            pk = _empty_buf(sizes["public_key"])
            sk = _empty_buf(sizes["secret_key"])
            _check(lib.OQS_SIG_keypair(sig, pk, sk), "OQS_SIG_keypair")
            return bytes(pk), bytes(sk)
        finally:
            lib.OQS_SIG_free(sig)

    def sig_sign(
        self, secret_key: bytes, message: bytes,
        algorithm: str = ML_DSA_DEFAULT,
    ) -> bytes:
        """Sign ``message``. Returns the signature bytes."""
        sizes = SIG_SIZES[algorithm]
        if len(secret_key) != sizes["secret_key"]:
            raise ValueError(
                f"secret key must be {sizes['secret_key']} bytes "
                f"for {algorithm}"
            )
        lib = self._lib
        sig = lib.OQS_SIG_new(algorithm.encode("ascii"))
        if not sig:
            raise ValueError(
                f"signature scheme not enabled in this liboqs: {algorithm}"
            )
        try:
            out = _empty_buf(sizes["signature"])
            out_len = ctypes.c_size_t(0)
            _check(
                lib.OQS_SIG_sign(
                    sig, out, ctypes.byref(out_len),
                    _buf(message), len(message), _buf(secret_key),
                ),
                "OQS_SIG_sign",
            )
            return bytes(out[: out_len.value])
        finally:
            lib.OQS_SIG_free(sig)

    def sig_verify(
        self, public_key: bytes, message: bytes, signature: bytes,
        algorithm: str = ML_DSA_DEFAULT,
    ) -> bool:
        """Verify ``signature`` over ``message``. Returns True/False.

        Returns False (rather than raising) for a bad signature, a
        tampered message, or a wrong public key.
        """
        sizes = SIG_SIZES[algorithm]
        if len(public_key) != sizes["public_key"]:
            raise ValueError(
                f"public key must be {sizes['public_key']} bytes "
                f"for {algorithm}"
            )
        if len(signature) > sizes["signature"]:
            return False
        lib = self._lib
        sig = lib.OQS_SIG_new(algorithm.encode("ascii"))
        if not sig:
            raise ValueError(
                f"signature scheme not enabled in this liboqs: {algorithm}"
            )
        try:
            status = lib.OQS_SIG_verify(
                sig, _buf(message), len(message),
                _buf(signature), len(signature), _buf(public_key),
            )
            return status == _OQS_SUCCESS
        finally:
            lib.OQS_SIG_free(sig)


_BACKEND: LibOQSBackend | None = None


def get_backend() -> LibOQSBackend:
    """Return the shared liboqs backend, loading it on first use.

    Raises :class:`PQBackendUnavailable` if liboqs cannot be loaded.
    """
    global _BACKEND
    if _BACKEND is None:
        _BACKEND = LibOQSBackend()
    return _BACKEND
