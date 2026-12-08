"""quantencrypt — quantum-safe encryption toolkit (prototype).

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets. See README.md.
"""

from .bb84 import BB84Result, simulate_bb84
from .hybrid import decrypt, derive_key, encrypt, generate_key
from .hybrid_kem import (
    MODE_CLASSICAL_ONLY,
    MODE_HYBRID,
    HybridEnvelope,
    open_envelope,
    seal,
    seal_classical_only,
)
from .keymgmt import KeyPairBundle, KeyStore
from .pq import (
    ML_DSA_DEFAULT,
    ML_KEM_DEFAULT,
    PQBackendUnavailable,
    backend_available,
    get_backend,
)
from .signatures import (
    ed25519_keypair,
    ed25519_sign,
    ed25519_verify,
    mldsa_keypair,
    mldsa_sign,
    mldsa_verify,
)

__all__ = [
    "BB84Result",
    "HybridEnvelope",
    "KeyPairBundle",
    "KeyStore",
    "ML_DSA_DEFAULT",
    "ML_KEM_DEFAULT",
    "MODE_CLASSICAL_ONLY",
    "MODE_HYBRID",
    "PQBackendUnavailable",
    "backend_available",
    "decrypt",
    "derive_key",
    "ed25519_keypair",
    "ed25519_sign",
    "ed25519_verify",
    "encrypt",
    "generate_key",
    "get_backend",
    "mldsa_keypair",
    "mldsa_sign",
    "mldsa_verify",
    "open_envelope",
    "seal",
    "seal_classical_only",
    "simulate_bb84",
]

__version__ = "0.2.0"
