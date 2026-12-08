"""Command-line demo for quantencrypt.

Runs the full loop end to end:
BB84 key exchange -> derive an AES key -> encrypt a message ->
decrypt it again.

Prototype disclaimer: demo only, not production-ready. See README.md.
"""

from __future__ import annotations

import argparse
import sys

from .bb84 import simulate_bb84
from .hybrid import decrypt, derive_key, encrypt


def demo(bits: int = 256, seed: int | None = None, eavesdropper: bool = False) -> int:
    result = simulate_bb84(n=bits, seed=seed, eavesdropper=eavesdropper)

    print(f"BB84: sent {result.bits_sent} qubits")
    print(f"BB84: sifted key length: {result.sifted_length} bits")
    print(f"BB84: QBER: {result.qber:.3f}")
    print(f"BB84: eavesdropper: {'yes' if result.eavesdropper else 'no'}")
    if result.qber > 0.11:
        print("ABORTED: QBER is high — an eavesdropper may be present. "
              "This key must not be used.")
        return 1
    if result.eavesdropper:
        print("Note: Eve was present, but this run's QBER stayed low — "
              "a single short run is not proof of safety.")

    if result.sifted_length < 8:
        print("Sifted key too short to derive a key. Try more bits.")
        return 1

    key = derive_key(result.sifted_key)
    message = "Hello, quantum-safe world!"
    ciphertext = encrypt(key, message)
    recovered = decrypt(key, ciphertext).decode("utf-8")

    print(f"Hybrid: encrypted {len(message.encode('utf-8'))} bytes "
          f"into {len(ciphertext)} bytes (AES-256-GCM)")
    print(f"Hybrid: decrypted message: {recovered!r}")
    print("Demo complete." if recovered == message else "Demo FAILED: mismatch.")
    return 0 if recovered == message else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="quantencrypt",
        description="quantencrypt demo — BB84 + hybrid AES-GCM encryption.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_parser = sub.add_parser("demo", help="Run the BB84 + hybrid demo.")
    demo_parser.add_argument("--bits", type=int, default=256,
                             help="Number of qubits to send (default: 256).")
    demo_parser.add_argument("--seed", type=int, default=None,
                             help="Random seed for a reproducible run.")
    demo_parser.add_argument("--eavesdropper", action="store_true",
                             help="Simulate Eve intercepting the channel.")

    args = parser.parse_args(argv)
    if args.command == "demo":
        return demo(bits=args.bits, seed=args.seed,
                    eavesdropper=args.eavesdropper)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
