"""quantencrypt — quantum-safe encryption toolkit (prototype).

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets. See README.md.
"""

from .bb84 import BB84Result, simulate_bb84
from .hybrid import decrypt, derive_key, encrypt, generate_key

__all__ = [
    "BB84Result",
    "decrypt",
    "derive_key",
    "encrypt",
    "generate_key",
    "simulate_bb84",
]

__version__ = "0.1.0"
