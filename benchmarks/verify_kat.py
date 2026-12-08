"""Verify the liboqs ctypes binding against liboqs's published KATs.

Reproduces liboqs's ``kat_kem`` program for ML-KEM-768, count 0, in
Python: it drives the NIST AES-256-CTR DRBG (the same DRBG
``tests/kat_kem.c`` uses) through liboqs's
``OQS_randombytes_custom_algorithm`` hook, runs keypair + encaps,
formats the output exactly like ``kat_kem`` does, and compares its
SHA-256 to the published value in liboqs's
``tests/KATs/kem/kats.json``.

This is a *development* check on the binding itself — it proves the
ctypes calls, buffer sizes, and argument order are right, because
any mistake changes the KAT output. It is not part of the test
suite (it needs a liboqs checkout for the reference hash file, and
it is slow to explain in a unit test), but the expected hash is
embedded here so the check works without the checkout too.

Usage::

    python benchmarks/verify_kat.py [--kats PATH/to/kats.json]

Exit code 0 means the binding reproduces the published KAT exactly.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from quantencrypt.pq import KEM_SIZES, find_liboqs_path  # noqa: E402

#: Published in liboqs ``tests/KATs/kem/kats.json`` (liboqs 0.13.0):
#: SHA-256 of ``kat_kem ML-KEM-768`` stdout for a single KAT (count 0).
EXPECTED_SINGLE_SHA256 = (
    "5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3"
)
ALGORITHM = "ML-KEM-768"


class NISTCTRDRBG:
    """AES-256-CTR DRBG exactly as in liboqs ``rand_nist.c``.

    ``Key`` (32 bytes) and ``V`` (16 bytes), AES-256-ECB for the
    block function, and the standard ``Update`` / generate steps.
    """

    def __init__(self) -> None:
        self.key = bytes(32)
        self.v = bytes(16)
        self.reseed_counter = 0

    @staticmethod
    def _aes256_ecb(key: bytes, block: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        encryptor = cipher.encryptor()
        return encryptor.update(block) + encryptor.finalize()

    @staticmethod
    def _increment(v: bytes) -> bytes:
        return ((int.from_bytes(v, "big") + 1) % (1 << 128)).to_bytes(16, "big")

    def _update(self, provided_data: bytes | None) -> None:
        temp = b""
        for _ in range(3):
            self.v = self._increment(self.v)
            temp += self._aes256_ecb(self.key, self.v)
        if provided_data is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided_data))
        self.key, self.v = temp[:32], temp[32:]

    def init(self, entropy_input: bytes, personalization: bytes | None = None) -> None:
        seed_material = bytearray(entropy_input)
        if personalization is not None:
            for i in range(48):
                seed_material[i] ^= personalization[i]
        self.key = bytes(32)
        self.v = bytes(16)
        self._update(bytes(seed_material))
        self.reseed_counter = 1

    def generate(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            self.v = self._increment(self.v)
            block = self._aes256_ecb(self.key, self.v)
            out += block[: min(16, n - len(out))]
        self._update(None)
        self.reseed_counter += 1
        return bytes(out)


def _declare(lib: ctypes.CDLL) -> None:
    c_char_p = ctypes.c_char_p
    c_void_p = ctypes.c_void_p
    c_size_t = ctypes.c_size_t
    c_int = ctypes.c_int
    c_uint8_p = ctypes.POINTER(ctypes.c_uint8)
    lib.OQS_KEM_new.restype = c_void_p
    lib.OQS_KEM_new.argtypes = [c_char_p]
    lib.OQS_KEM_free.restype = None
    lib.OQS_KEM_free.argtypes = [c_void_p]
    lib.OQS_KEM_keypair.restype = c_int
    lib.OQS_KEM_keypair.argtypes = [c_void_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_encaps.restype = c_int
    lib.OQS_KEM_encaps.argtypes = [c_void_p, c_uint8_p, c_uint8_p, c_uint8_p]
    lib.OQS_KEM_decaps.restype = c_int
    lib.OQS_KEM_decaps.argtypes = [c_void_p, c_uint8_p, c_uint8_p, c_uint8_p]
    lib.OQS_randombytes.restype = None
    lib.OQS_randombytes.argtypes = [c_uint8_p, c_size_t]
    lib.OQS_randombytes_custom_algorithm.restype = None
    lib.OQS_randombytes_custom_algorithm.argtypes = [c_void_p]


def _buf(data: bytes) -> ctypes.Array:
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


def _empty(size: int) -> ctypes.Array:
    return (ctypes.c_uint8 * size)()


def reproduce_kat_stdout(lib_path: str) -> str:
    """Run the kat_kem count-0 flow and return its stdout text."""
    lib = ctypes.CDLL(lib_path)
    _declare(lib)
    sizes = KEM_SIZES[ALGORITHM]

    drbg = NISTCTRDRBG()
    callback_type = ctypes.CFUNCTYPE(
        None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
    )

    def _randombytes(buf, n):
        data = drbg.generate(n)
        ctypes.memmove(buf, data, n)

    # Keep the callback alive for the whole run.
    callback = callback_type(_randombytes)
    lib.OQS_randombytes_custom_algorithm(callback)

    # kat_kem: entropy_input[i] = i, seed the DRBG, draw the 48-byte
    # seed, then re-seed the DRBG with it.
    drbg.init(bytes(range(48)))
    seed_buf = _empty(48)
    lib.OQS_randombytes(seed_buf, 48)
    seed = bytes(seed_buf)
    drbg.init(seed)

    kem = lib.OQS_KEM_new(ALGORITHM.encode("ascii"))
    if not kem:
        raise RuntimeError(f"{ALGORITHM} not enabled in this liboqs")
    try:
        pk = _empty(sizes["public_key"])
        sk = _empty(sizes["secret_key"])
        if lib.OQS_KEM_keypair(kem, pk, sk) != 0:
            raise RuntimeError("OQS_KEM_keypair failed")
        ct = _empty(sizes["ciphertext"])
        ss = _empty(sizes["shared_secret"])
        if lib.OQS_KEM_encaps(kem, ct, ss, pk) != 0:
            raise RuntimeError("OQS_KEM_encaps failed")
        ss_dec = _empty(sizes["shared_secret"])
        if lib.OQS_KEM_decaps(kem, ss_dec, ct, sk) != 0:
            raise RuntimeError("OQS_KEM_decaps failed")
        if bytes(ss_dec) != bytes(ss):
            raise RuntimeError("KAT decapsulated secret differs")
    finally:
        lib.OQS_KEM_free(kem)

    # Format exactly like OQS_fprintBstr in tests/test_helpers.c:
    # "<label><UPPERCASE hex>\n", preceded by "count = 0\n".
    lines = [
        "count = 0",
        f"seed = {seed.hex().upper()}",
        f"pk = {bytes(pk).hex().upper()}",
        f"sk = {bytes(sk).hex().upper()}",
        f"ct = {bytes(ct).hex().upper()}",
        f"ss = {bytes(ss).hex().upper()}",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_kat",
        description="Verify the liboqs binding against the ML-KEM-768 KAT.",
    )
    parser.add_argument("--kats", type=Path, default=None,
                        help="Path to liboqs tests/KATs/kem/kats.json "
                             "(default: use the embedded expected hash).")
    args = parser.parse_args(argv)

    expected = EXPECTED_SINGLE_SHA256
    if args.kats is not None:
        kats = json.loads(args.kats.read_text())
        expected = kats[ALGORITHM]["single"]
        print(f"Expected hash from {args.kats}: {expected}")

    lib_path = find_liboqs_path()
    if lib_path is None:
        print("liboqs not found — cannot verify KATs.", file=sys.stderr)
        return 1
    print(f"Using liboqs: {lib_path}")
    stdout = reproduce_kat_stdout(lib_path)
    digest = hashlib.sha256(stdout.encode()).hexdigest()
    print(f"Reproduced KAT SHA-256: {digest}")
    print(f"Expected   KAT SHA-256: {expected}")
    if digest == expected:
        print("KAT VERIFIED: the binding reproduces liboqs's published "
              "ML-KEM-768 KAT exactly.")
        return 0
    print("KAT MISMATCH: the binding does not reproduce the published "
          "KAT — do not trust it.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
