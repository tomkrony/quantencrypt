"""Encrypt / decrypt a chat-style message with quantencrypt.

Example integration: a chat app encrypts each message with the hybrid
module before sending it, and the recipient decrypts it with the same
key. The wire format is a JSON envelope::

    {"sender": "alice", "ciphertext_b64": "<nonce || ciphertext || tag, base64>"}

Usage (from the repository root, after ``pip install -e .``)::

    # Alice sends a message (BB84-derived key, seeded for the demo)
    python examples/encrypt_message.py send --from alice "Meet at 18:00"
    # -> prints a JSON envelope; send that JSON to Bob.

    # Bob receives it (same seed, so he derives the same key)
    python examples/encrypt_message.py receive --seed 42 '<envelope JSON>'

    # Or with a shared random key file instead of BB84:
    python examples/encrypt_message.py send --from alice --key-file chat.key "Hi"
    python examples/encrypt_message.py receive --key-file chat.key '<envelope JSON>'

Decryption fails if the envelope was tampered with or the wrong key
is used. The sender name is *not* authenticated — it is just a label
in the envelope. Do not rely on it for identity.

Prototype disclaimer: demo only, not production-ready software. The
BB84 key exchange here is a simulation, not a real quantum channel.
Do not use it to protect real secrets.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

# Allow running as a plain script from the repo root, as well as after
# ``pip install -e .``.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from quantencrypt.bb84 import simulate_bb84
from quantencrypt.hybrid import decrypt, derive_key, encrypt, generate_key

QBER_ABORT = 0.11


def encrypt_message(key: bytes, sender: str, plaintext: str) -> str:
    """Encrypt a chat message, returning a JSON envelope string."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes (AES-256)")
    ciphertext = encrypt(key, plaintext)
    envelope = {
        "sender": sender,
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope)


def decrypt_message(key: bytes, envelope_json: str) -> tuple[str, str]:
    """Decrypt a JSON envelope, returning ``(sender, plaintext)``.

    Raises an exception if the envelope is malformed, the key is
    wrong, or the ciphertext was tampered with.
    """
    if len(key) != 32:
        raise ValueError("key must be 32 bytes (AES-256)")
    envelope = json.loads(envelope_json)
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])
    plaintext = decrypt(key, ciphertext).decode("utf-8")
    return envelope.get("sender", ""), plaintext


def _key_from_bb84(bits: int, seed: int | None, eavesdropper: bool) -> bytes:
    result = simulate_bb84(n=bits, seed=seed, eavesdropper=eavesdropper)
    print(f"BB84: sent {result.bits_sent} qubits, "
          f"sifted key {result.sifted_length} bits, QBER {result.qber:.3f}",
          file=sys.stderr)
    if result.qber > QBER_ABORT:
        raise ValueError(
            "QBER is above 11% — an eavesdropper may be present. "
            "This key must not be used."
        )
    return derive_key(result.sifted_key)


def _key(args: argparse.Namespace, for_send: bool) -> bytes:
    if args.key_file is not None:
        if for_send and not args.key_file.exists():
            key = generate_key()
            args.key_file.write_bytes(key)
            print(f"Wrote fresh random key to {args.key_file} — keep it secret.",
                  file=sys.stderr)
            return key
        if not args.key_file.exists():
            raise ValueError(f"Key file not found: {args.key_file}")
        key = args.key_file.read_bytes()
        if len(key) != 32:
            raise ValueError("Key file must contain exactly 32 bytes.")
        return key
    return _key_from_bb84(args.bits, args.seed, args.eavesdropper)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="encrypt_message",
        description="Encrypt/decrypt a chat message with quantencrypt (demo).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    send = sub.add_parser("send", help="Encrypt a message and print the envelope.")
    send.add_argument("--from", dest="sender", required=True,
                      help="Sender name (label only, not authenticated).")
    send.add_argument("message", help="Message text to encrypt.")

    receive = sub.add_parser("receive", help="Decrypt a JSON envelope.")
    receive.add_argument("envelope", help="JSON envelope string.")

    for p in (send, receive):
        p.add_argument("--bits", type=int, default=256,
                       help="Qubits for the BB84 exchange (default: 256).")
        p.add_argument("--seed", type=int, default=None,
                       help="Seed for a reproducible BB84 run.")
        p.add_argument("--eavesdropper", action="store_true",
                       help="Simulate Eve intercepting the channel.")
        p.add_argument("--key-file", type=Path, default=None,
                       help="Use a random 32-byte key file instead of BB84.")

    args = parser.parse_args(argv)
    try:
        if args.command == "send":
            key = _key(args, for_send=True)
            print(encrypt_message(key, args.sender, args.message))
        else:
            key = _key(args, for_send=False)
            sender, plaintext = decrypt_message(key, args.envelope)
            print(f"{sender}: {plaintext}")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
