"""Encrypt / decrypt a file with quantencrypt's hybrid module.

Example integration: encrypt a file with a key derived from a simulated
BB84 key exchange, or with a random key saved to a key file.

Usage (from the repository root, after ``pip install -e .``)::

    # Encrypt with a BB84-derived key (seeded, reproducible for a demo)
    python examples/encrypt_file.py encrypt notes.txt notes.txt.qe --seed 42
    python examples/encrypt_file.py decrypt notes.txt.qe notes-restored.txt --seed 42

    # Or encrypt with a fresh random key, saved to a key file
    python examples/encrypt_file.py encrypt notes.txt notes.txt.qe --key-file my.key
    python examples/encrypt_file.py decrypt notes.txt.qe notes-restored.txt --key-file my.key

The encrypted file is ``nonce || ciphertext || tag`` (AES-256-GCM), the
same format as :func:`quantencrypt.hybrid.encrypt`. Decryption fails
(authentication error) if the file was tampered with or the wrong key
is used. Keep the key file secret and never commit it.

Prototype disclaimer: demo only, not production-ready software. The
BB84 key exchange here is a simulation, not a real quantum channel.
Do not use it to protect real secrets.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running as a plain script from the repo root, as well as after
# ``pip install -e .``.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from quantencrypt.bb84 import simulate_bb84
from quantencrypt.hybrid import decrypt, derive_key, encrypt, generate_key

QBER_ABORT = 0.11


def _key_from_bb84(bits: int, seed: int | None, eavesdropper: bool) -> bytes:
    """Derive an AES key from a simulated BB84 exchange.

    Aborts (raises ValueError) if the QBER is above the 11% threshold,
    because such a key must not be used.
    """
    result = simulate_bb84(n=bits, seed=seed, eavesdropper=eavesdropper)
    print(f"BB84: sent {result.bits_sent} qubits, "
          f"sifted key {result.sifted_length} bits, QBER {result.qber:.3f}")
    if result.qber > QBER_ABORT:
        raise ValueError(
            "QBER is above 11% — an eavesdropper may be present. "
            "This key must not be used."
        )
    if result.sifted_length < 8:
        raise ValueError("Sifted key too short to derive a key. Try more bits.")
    return derive_key(result.sifted_key)


def _load_or_make_key(key_file: Path | None, bits: int, seed: int | None,
                      eavesdropper: bool, for_encrypt: bool) -> bytes:
    if key_file is not None:
        if for_encrypt and not key_file.exists():
            key = generate_key()
            key_file.write_bytes(key)
            print(f"Wrote fresh random key to {key_file} — keep it secret.")
            return key
        if not key_file.exists():
            raise ValueError(f"Key file not found: {key_file}")
        key = key_file.read_bytes()
        if len(key) != 32:
            raise ValueError("Key file must contain exactly 32 bytes.")
        return key
    return _key_from_bb84(bits, seed, eavesdropper)


def cmd_encrypt(args: argparse.Namespace) -> int:
    key = _load_or_make_key(args.key_file, args.bits, args.seed,
                            args.eavesdropper, for_encrypt=True)
    plaintext = args.input.read_bytes()
    args.output.write_bytes(encrypt(key, plaintext))
    print(f"Encrypted {len(plaintext)} bytes -> {args.output} "
          f"({args.output.stat().st_size} bytes, AES-256-GCM)")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    key = _load_or_make_key(args.key_file, args.bits, args.seed,
                            args.eavesdropper, for_encrypt=False)
    data = args.input.read_bytes()
    try:
        plaintext = decrypt(key, data)
    except Exception as exc:  # authentication failure from AES-GCM
        print(f"Decryption failed: {exc} — wrong key, or the file "
              "was tampered with.", file=sys.stderr)
        return 1
    args.output.write_bytes(plaintext)
    print(f"Decrypted {len(data)} bytes -> {args.output} "
          f"({len(plaintext)} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="encrypt_file",
        description="Encrypt/decrypt a file with quantencrypt (demo).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("encrypt", "Encrypt a file."),
        ("decrypt", "Decrypt a file encrypted with this tool."),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("input", type=Path, help="Input file.")
        p.add_argument("output", type=Path, help="Output file.")
        p.add_argument("--bits", type=int, default=256,
                       help="Qubits for the BB84 exchange (default: 256).")
        p.add_argument("--seed", type=int, default=None,
                       help="Seed for a reproducible BB84 run.")
        p.add_argument("--eavesdropper", action="store_true",
                       help="Simulate Eve intercepting the channel.")
        p.add_argument("--key-file", type=Path, default=None,
                       help="Use a random 32-byte key file instead of BB84 "
                            "(created on encrypt if it does not exist).")

    args = parser.parse_args(argv)
    try:
        if args.command == "encrypt":
            return cmd_encrypt(args)
        return cmd_decrypt(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
