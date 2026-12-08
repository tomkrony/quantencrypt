"""Encrypt / decrypt a file with quantencrypt's real hybrid KEM.

Example integration: encrypt a file for a recipient whose keys live
in a :class:`quantencrypt.keymgmt.KeyStore` directory. The key
exchange is ML-KEM-768 + X25519 (via liboqs), the data cipher is
AES-256-GCM, and the envelope is a JSON document (see
:mod:`quantencrypt.hybrid_kem`).

Usage (from the repository root, after ``pip install -e .``)::

    # Generate the recipient's keys (needs liboqs; see docs/pqc-status.md)
    python examples/encrypt_file_pq.py genkeys keys/alice

    # Encrypt a file for Alice (her public keys are enough)
    python examples/encrypt_file_pq.py encrypt keys/alice notes.txt notes.txt.qe

    # Decrypt with Alice's keystore (needs her secret keys)
    python examples/encrypt_file_pq.py decrypt keys/alice notes.txt.qe notes-restored.txt

    # Rotate Alice's keys; files sealed to the old keys still open
    python examples/encrypt_file_pq.py rotate keys/alice

Without liboqs, ``genkeys`` fails with a clear error telling you to
install it; use ``genkeys --classical-only`` only if you explicitly
want the X25519-only path (the envelope will say so).

The encrypted file is a JSON envelope (base64 fields). Keep the
keystore directory secret and never commit it.

Prototype disclaimer: demo only, not production-ready software. Do
not use it to protect real secrets.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running as a plain script from the repo root, as well as after
# ``pip install -e .``.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from quantencrypt.hybrid_kem import HybridEnvelope  # noqa: E402
from quantencrypt.keymgmt import KeyStore  # noqa: E402
from quantencrypt.pq import PQBackendUnavailable  # noqa: E402


def _store(keystore: Path) -> KeyStore:
    return KeyStore(keystore)


def cmd_genkeys(args: argparse.Namespace) -> int:
    store = _store(args.keystore)
    name = args.name
    try:
        bundle = store.generate(name, with_pq=not args.classical_only)
    except PQBackendUnavailable as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Generated key bundle {name!r} in {args.keystore} "
          f"(key id {bundle.key_id}, "
          f"{'hybrid ML-KEM-768 + X25519' if bundle.has_pq else 'classical-only X25519'})")
    print("Keep the keystore secret — secret keys are stored with mode 0600.")
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    store = _store(args.keystore)
    try:
        envelope = store.seal_for(args.name, args.input.read_bytes())
    except (ValueError, PQBackendUnavailable) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    args.output.write_text(envelope.to_json())
    print(f"Encrypted {len(args.input.read_bytes())} bytes -> {args.output} "
          f"({args.output.stat().st_size} bytes, mode: {envelope.mode})")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    store = _store(args.keystore)
    try:
        envelope = HybridEnvelope.from_json(args.input.read_text())
        plaintext = store.open_with_grace(args.name, envelope)
    except (ValueError, PQBackendUnavailable) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # authentication failure from AES-GCM
        print(f"Decryption failed: {exc} — wrong keys, or the file "
              "was tampered with.", file=sys.stderr)
        return 1
    args.output.write_bytes(plaintext)
    print(f"Decrypted {len(args.input.read_bytes())} bytes -> {args.output} "
          f"({len(plaintext)} bytes)")
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    store = _store(args.keystore)
    try:
        bundle = store.rotate(args.name)
    except (ValueError, PQBackendUnavailable) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Rotated {args.name!r}: new key id {bundle.key_id}. "
          "The previous keys are kept for a grace period so files "
          "sealed to them still decrypt.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="encrypt_file_pq",
        description="Encrypt/decrypt a file with the hybrid ML-KEM + "
                    "X25519 key exchange (demo).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("genkeys", help="Generate a key bundle.")
    p.add_argument("keystore", type=Path, help="Keystore directory.")
    p.add_argument("name", nargs="?", default="alice",
                   help="Bundle name (default: alice).")
    p.add_argument("--classical-only", action="store_true",
                   help="Generate X25519 keys only (no liboqs needed; "
                        "NOT post-quantum).")
    p.set_defaults(func=cmd_genkeys)

    for name, help_text in (
        ("encrypt", "Encrypt a file."),
        ("decrypt", "Decrypt a file encrypted with this tool."),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("keystore", type=Path, help="Keystore directory.")
        p.add_argument("name", help="Bundle name.")
        p.add_argument("input", type=Path, help="Input file.")
        p.add_argument("output", type=Path, help="Output file.")
        p.set_defaults(func=cmd_encrypt if name == "encrypt" else cmd_decrypt)

    p = sub.add_parser("rotate", help="Rotate a bundle's keys.")
    p.add_argument("keystore", type=Path, help="Keystore directory.")
    p.add_argument("name", nargs="?", default="alice",
                   help="Bundle name (default: alice).")
    p.set_defaults(func=cmd_rotate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
