"""Command-line demo for quantencrypt.

Two demos:

- ``demo`` — the BB84 simulation: a teaching model of quantum key
  distribution, not a real quantum channel. Education only.
- ``hybrid`` — the real key exchange: ML-KEM-768 + X25519 hybrid
  encapsulation (via liboqs), HKDF key derivation, AES-256-GCM
  encryption, and signatures for authenticity. This is the Phase 2
  demo path. Without liboqs it runs the classical-only X25519 path
  and says so loudly.

Prototype disclaimer: demo only, not production-ready. See README.md.
"""

from __future__ import annotations

import argparse
import sys
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from .bb84 import simulate_bb84
from .hybrid import decrypt, derive_key, encrypt
from .qkd import CloudSimulatorChannel, SimulatedChannel, run_qkd
from .hybrid_kem import (
    MODE_CLASSICAL_ONLY,
    MODE_HYBRID,
    open_envelope,
    seal,
    seal_classical_only,
    x25519_private_to_bytes,
)
from .pq import (
    ML_DSA_DEFAULT,
    ML_KEM_DEFAULT,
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


def hybrid_demo(message: str = "Hello, quantum-safe world!",
                require_pq: bool = False) -> int:
    """Real hybrid key exchange demo: ML-KEM + X25519 -> AES-256-GCM.

    Generates a recipient keypair, seals ``message`` for it,
    authenticates the envelope with signatures, opens it again,
    and verifies everything. Prints key / ciphertext sizes and
    timings so the cost of the post-quantum parts is visible.

    Without liboqs this runs the classical-only X25519 path and
    says so explicitly (exit code still 0, because the classical
    parts are real); with ``--require-pq`` it exits 2 instead.
    """
    print("quantencrypt hybrid demo — ML-KEM + X25519 -> AES-256-GCM")
    pq_available = backend_available()
    if pq_available:
        backend = get_backend()
        kems = backend.kem_algorithms()
        sigs = backend.sig_algorithms()
        print(f"Post-quantum backend: liboqs "
              f"(ML-KEM-768 and ML-DSA-65 available; "
              f"{len(kems)} KEMs, {len(sigs)} signature schemes enabled)")
    else:
        print("Post-quantum backend: NOT AVAILABLE (liboqs not installed)")
        print("  -> running the classical-only X25519 path. This is NOT")
        print("     post-quantum. Install liboqs (see docs/pqc-status.md)")
        print("     and re-run for the real hybrid exchange.")
        if require_pq:
            print("Aborted: --require-pq was given but liboqs is missing.")
            return 2

    # -- recipient key generation -----------------------------------
    t0 = time.perf_counter()
    if pq_available:
        kem_pk, kem_sk = backend.kem_keypair(ML_KEM_DEFAULT)
        mldsa_pk, mldsa_sk = mldsa_keypair(ML_DSA_DEFAULT)
        print(f"ML-KEM-768 keypair: public {len(kem_pk)} bytes, "
              f"secret {len(kem_sk)} bytes "
              f"({time.perf_counter() - t0:.3f}s)")
        print(f"ML-DSA-65 keypair: public {len(mldsa_pk)} bytes, "
              f"secret {len(mldsa_sk)} bytes")
    else:
        kem_pk = kem_sk = None
        mldsa_pk = mldsa_sk = None

    x25519_private = X25519PrivateKey.generate()
    x25519_sk = x25519_private_to_bytes(x25519_private)
    x25519_pk = x25519_private.public_key().public_bytes_raw()
    ed_pk, ed_sk = ed25519_keypair()
    print(f"X25519 keypair: public {len(x25519_pk)} bytes, "
          f"secret {len(x25519_sk)} bytes")

    # -- seal --------------------------------------------------------
    t0 = time.perf_counter()
    if pq_available:
        assert kem_pk is not None
        envelope = seal(message, kem_pk, x25519_pk)
        mode = MODE_HYBRID
    else:
        envelope = seal_classical_only(message, x25519_pk)
        mode = MODE_CLASSICAL_ONLY
    seal_s = time.perf_counter() - t0
    kem_ct_len = len(envelope.kem_ciphertext or b"")
    total_overhead = kem_ct_len + len(envelope.x25519_ephemeral_public) \
        + len(envelope.nonce) + 16  # GCM tag
    print(f"Sealed {len(message.encode('utf-8'))} bytes in {seal_s:.3f}s "
          f"(mode: {mode})")
    print(f"  KEM ciphertext: {kem_ct_len} bytes"
          + (" (ML-KEM-768)" if pq_available else " (none — classical-only)"))
    print(f"  X25519 ephemeral public key: "
          f"{len(envelope.x25519_ephemeral_public)} bytes")
    print(f"  Total encapsulation overhead: {total_overhead} bytes "
          f"(KEM ct + ephemeral pk + nonce + GCM tag)")

    # -- authenticate the envelope ----------------------------------
    envelope_json = envelope.to_json().encode("utf-8")
    ed_sig = ed25519_sign(ed_sk, envelope_json)
    print(f"Ed25519 signature over envelope: {len(ed_sig)} bytes "
          f"(classical — interim authenticity)")
    print(f"  Ed25519 verifies: "
          f"{ed25519_verify(ed_pk, envelope_json, ed_sig)}")
    if pq_available:
        assert mldsa_sk is not None and mldsa_pk is not None
        pq_sig = mldsa_sign(mldsa_sk, envelope_json)
        print(f"ML-DSA-65 signature over envelope: {len(pq_sig)} bytes "
              f"(post-quantum)")
        print(f"  ML-DSA-65 verifies: "
              f"{mldsa_verify(mldsa_pk, envelope_json, pq_sig)}")

    # -- open ---------------------------------------------------------
    t0 = time.perf_counter()
    recovered = open_envelope(envelope, kem_sk, x25519_sk).decode("utf-8")
    print(f"Opened envelope in {time.perf_counter() - t0:.3f}s; "
          f"decrypted message: {recovered!r}")
    ok = recovered == message
    print("Hybrid demo complete." if ok else "Hybrid demo FAILED: mismatch.")
    if not pq_available:
        print("Note: this run was classical-only. The encryption and")
        print("signatures above are real, but nothing here is")
        print("post-quantum until liboqs is installed.")
    return 0 if ok else 1


def qkd_demo(
    bits: int = 1024,
    seed: int | None = None,
    noise: float = 0.0,
    eavesdropper: bool = False,
    channel: str = "simulated",
) -> int:
    """Run a BB84 key exchange over a QKD channel adapter.

    Unlike ``demo`` (the raw simulation), this runs the Phase 3
    path: channel adapter, error correction, and privacy
    amplification, with the key rate reported. Aborts (exit 1)
    when the QBER is too high or reconciliation fails.
    """
    if channel == "cloud":
        ch: SimulatedChannel = CloudSimulatorChannel(
            noise_rate=noise, eavesdropper=eavesdropper
        )
    elif channel == "simulated":
        ch = SimulatedChannel(noise_rate=noise, eavesdropper=eavesdropper)
    else:
        print(f"Unknown channel: {channel!r} (use simulated or cloud)")
        return 2
    result = run_qkd(ch, n=bits, seed=seed)
    print(f"QKD: channel {result.channel_name} ({result.channel_backend})")
    print(f"QKD: sent {result.bits_sent} qubits, "
          f"sifted {result.sifted_length} bits "
          f"(sift rate {result.sift_rate:.3f})")
    print(f"QKD: QBER: {result.qber:.3f}")
    print(f"QKD: bits corrected: {result.bits_corrected}, "
          f"parity bits leaked: {result.parity_bits_leaked}")
    if result.aborted:
        print(f"ABORTED: {result.abort_reason}")
        return 1
    assert result.final_key is not None
    print(f"QKD: final key: {result.final_key_bits} bits "
          f"(key rate {result.key_rate:.3f} bits/qubit)")
    print("QKD complete.")
    return 0


def api_server(host: str, port: int, admin_key: str | None,
               store_dir: str | None, audit_file: str | None) -> int:
    """Start the prototype API server (needs the ``api`` extra)."""
    try:
        from .api import main as api_main
    except ImportError:
        print("The API needs FastAPI: pip install -e \".[api]\" "
              "and re-run `quantencrypt api`.")
        return 2
    argv = ["--host", host, "--port", str(port)]
    if admin_key:
        argv += ["--admin-key", admin_key]
    if store_dir:
        argv += ["--store-dir", store_dir]
    if audit_file:
        argv += ["--audit-file", audit_file]
    return api_main(argv)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="quantencrypt",
        description="quantencrypt demo — BB84 simulation, QKD channel "
                    "runs, real post-quantum hybrid key exchange, or "
                    "the prototype API server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_parser = sub.add_parser(
        "demo", help="Run the BB84 simulation + hybrid demo (education).")
    demo_parser.add_argument("--bits", type=int, default=256,
                             help="Number of qubits to send (default: 256).")
    demo_parser.add_argument("--seed", type=int, default=None,
                             help="Random seed for a reproducible run.")
    demo_parser.add_argument("--eavesdropper", action="store_true",
                             help="Simulate Eve intercepting the channel.")

    hybrid_parser = sub.add_parser(
        "hybrid",
        help="Run the real hybrid demo: ML-KEM + X25519 -> AES-256-GCM.")
    hybrid_parser.add_argument("--message", type=str,
                               default="Hello, quantum-safe world!",
                               help="Message to seal and open.")
    hybrid_parser.add_argument("--require-pq", action="store_true",
                               help="Fail instead of falling back to the "
                                    "classical-only path when liboqs is "
                                    "missing.")

    qkd_parser = sub.add_parser(
        "qkd",
        help="Run a BB84 key exchange over a QKD channel adapter, "
             "with error correction and privacy amplification.")
    qkd_parser.add_argument("--bits", type=int, default=1024,
                            help="Number of qubits to send (default: 1024).")
    qkd_parser.add_argument("--seed", type=int, default=None,
                            help="Random seed for a reproducible run.")
    qkd_parser.add_argument("--noise", type=float, default=0.0,
                            help="Channel noise rate 0-1 (default: 0).")
    qkd_parser.add_argument("--eavesdropper", action="store_true",
                            help="Simulate Eve intercepting the channel.")
    qkd_parser.add_argument("--channel", choices=["simulated", "cloud"],
                            default="simulated",
                            help="Channel adapter (default: simulated).")

    api_parser = sub.add_parser(
        "api",
        help="Start the prototype API server (needs the api extra).")
    api_parser.add_argument("--host", default="127.0.0.1")
    api_parser.add_argument("--port", type=int, default=8000)
    api_parser.add_argument("--admin-key", default=None)
    api_parser.add_argument("--store-dir", default=None)
    api_parser.add_argument("--audit-file", default=None)

    args = parser.parse_args(argv)
    if args.command == "demo":
        return demo(bits=args.bits, seed=args.seed,
                    eavesdropper=args.eavesdropper)
    if args.command == "hybrid":
        return hybrid_demo(message=args.message,
                           require_pq=args.require_pq)
    if args.command == "qkd":
        return qkd_demo(bits=args.bits, seed=args.seed, noise=args.noise,
                        eavesdropper=args.eavesdropper,
                        channel=args.channel)
    if args.command == "api":
        return api_server(host=args.host, port=args.port,
                          admin_key=args.admin_key,
                          store_dir=args.store_dir,
                          audit_file=args.audit_file)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
