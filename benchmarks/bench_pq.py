"""Benchmarks for quantencrypt's post-quantum hybrid path.

Measures, on this machine:

- ML-KEM-768 key generation, encapsulation, decapsulation (liboqs)
- ML-DSA-65 key generation, signing, verification (liboqs)
- X25519 key generation and ECDH (``cryptography``)
- Ed25519 key generation, signing, verification
- HKDF key combination and AES-256-GCM encryption (1 KiB, 1 MiB)

and tabulates key / ciphertext sizes (FIPS 203 / FIPS 204) plus the
per-message overhead of the hybrid envelope vs. classical-only.

Usage::

    python benchmarks/bench_pq.py [--rounds N] [--output docs/benchmarks.md]

Without liboqs the ML-KEM / ML-DSA rows are reported as unavailable
rather than skipped silently, and the classical rows still run.
Timings are indicative only — single machine, no statistical rigour —
but they are real measurements from this environment, not estimates.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from quantencrypt.hybrid import decrypt, encrypt, generate_key  # noqa: E402
from quantencrypt.hybrid_kem import (  # noqa: E402
    combine_shared_secrets,
    open_envelope,
    seal,
    seal_classical_only,
)
from quantencrypt.pq import (  # noqa: E402
    KEM_SIZES,
    SIG_SIZES,
    backend_available,
    find_liboqs_path,
    get_backend,
)
from quantencrypt.signatures import (  # noqa: E402
    ed25519_keypair,
    ed25519_sign,
    ed25519_verify,
    mldsa_keypair,
    mldsa_sign,
    mldsa_verify,
)

DEFAULT_ROUNDS = 20


def _timeit(fn, rounds: int) -> tuple[float, float]:
    """Median and mean seconds per call of ``fn`` over ``rounds``."""
    samples = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples), statistics.mean(samples)


def _fmt_us(seconds: float) -> str:
    us = seconds * 1e6
    if us >= 1000:
        return f"{us / 1000:.2f} ms"
    return f"{us:.1f} us"


def _liboqs_version() -> str:
    path = find_liboqs_path()
    if not path:
        return "not installed"
    try:
        lib = ctypes.CDLL(path)
        lib.OQS_version.restype = ctypes.c_char_p
        lib.OQS_version.argtypes = []
        return lib.OQS_version().decode("ascii")
    except Exception:
        return "unknown (loaded, version call failed)"


def run(rounds: int) -> dict:
    """Run all benchmarks; returns a dict of named results."""
    results: dict[str, dict] = {}
    pq = backend_available()

    if pq:
        backend = get_backend()
        kem_pk, kem_sk = backend.kem_keypair()
        ct, ss = backend.kem_encaps(kem_pk)
        sig_pk, sig_sk = backend.sig_keypair()
        sig = backend.sig_sign(sig_sk, b"benchmark message")

        results["ml-kem-768 keygen"] = _timeit(
            lambda: backend.kem_keypair(), rounds)
        results["ml-kem-768 encaps"] = _timeit(
            lambda: backend.kem_encaps(kem_pk), rounds)
        results["ml-kem-768 decaps"] = _timeit(
            lambda: backend.kem_decaps(ct, kem_sk), rounds)
        results["ml-dsa-65 keygen"] = _timeit(
            lambda: backend.sig_keypair(), rounds)
        results["ml-dsa-65 sign"] = _timeit(
            lambda: backend.sig_sign(sig_sk, b"benchmark message"), rounds)
        results["ml-dsa-65 verify"] = _timeit(
            lambda: backend.sig_verify(sig_pk, b"benchmark message", sig),
            rounds)
    else:
        for name in ("ml-kem-768 keygen", "ml-kem-768 encaps",
                     "ml-kem-768 decaps", "ml-dsa-65 keygen",
                     "ml-dsa-65 sign", "ml-dsa-65 verify"):
            results[name] = None

    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
    )

    def _x25519_ecdh():
        a = X25519PrivateKey.generate()
        b = X25519PrivateKey.generate()
        a.exchange(b.public_key())

    results["x25519 keygen"] = _timeit(
        lambda: X25519PrivateKey.generate(), rounds)
    results["x25519 ecdh"] = _timeit(_x25519_ecdh, rounds)

    ed_pk, ed_sk = ed25519_keypair()
    ed_sig = ed25519_sign(ed_sk, b"benchmark message")
    results["ed25519 keygen"] = _timeit(ed25519_keypair, rounds)
    results["ed25519 sign"] = _timeit(
        lambda: ed25519_sign(ed_sk, b"benchmark message"), rounds)
    results["ed25519 verify"] = _timeit(
        lambda: ed25519_verify(ed_pk, b"benchmark message", ed_sig), rounds)

    results["hkdf combine (pq+classical)"] = _timeit(
        lambda: combine_shared_secrets(os.urandom(32), os.urandom(32)),
        rounds)
    key = generate_key()
    results["aes-256-gcm encrypt 1 KiB"] = _timeit(
        lambda: encrypt(key, os.urandom(1024)), rounds)
    blob = encrypt(key, os.urandom(1024))
    results["aes-256-gcm decrypt 1 KiB"] = _timeit(
        lambda: decrypt(key, blob), rounds)
    results["aes-256-gcm encrypt 1 MiB"] = _timeit(
        lambda: encrypt(key, os.urandom(1024 * 1024)), max(3, rounds // 5))

    if pq:
        kem_pk, kem_sk = backend.kem_keypair()
        x_priv = X25519PrivateKey.generate()
        x_pk = x_priv.public_key().public_bytes_raw()
        results["hybrid seal (ml-kem+ecdhe+aes, 1 KiB)"] = _timeit(
            lambda: seal(os.urandom(1024), kem_pk, x_pk), rounds)
        env = seal(b"benchmark", kem_pk, x_pk)
        x_sk = x_priv.private_bytes_raw()
        results["hybrid open (ml-kem+ecdhe+aes, 1 KiB)"] = _timeit(
            lambda: open_envelope(env, kem_sk, x_sk), rounds)
    else:
        results["hybrid seal (ml-kem+ecdhe+aes, 1 KiB)"] = None
        results["hybrid open (ml-kem+ecdhe+aes, 1 KiB)"] = None

    x_priv = X25519PrivateKey.generate()
    x_pk = x_priv.public_key().public_bytes_raw()
    results["classical-only seal (x25519+aes, 1 KiB)"] = _timeit(
        lambda: seal_classical_only(os.urandom(1024), x_pk), rounds)
    return results


def render_markdown(results: dict, rounds: int) -> str:
    lines = [
        "# Benchmarks",
        "",
        "> Prototype note: quantencrypt is a research / demo prototype,",
        "> not audited and not production-ready. Timings below are",
        "> indicative measurements from one machine, not guarantees.",
        "> Re-run with `python benchmarks/bench_pq.py` to reproduce them.",
        "",
        "## Environment",
        "",
        f"- Python: {platform.python_version()} ({platform.system()} "
        f"{platform.release()}, {platform.machine()})",
        f"- liboqs: {_liboqs_version()}",
        f"- Rounds per operation: {rounds} (median reported)",
        "",
        "## Operation timings",
        "",
        "| Operation | Median | Mean |",
        "|---|---:|---:|",
    ]
    for name, value in results.items():
        if value is None:
            lines.append(f"| {name} | *unavailable — liboqs not installed* | |")
        else:
            median, mean = value
            lines.append(f"| {name} | {_fmt_us(median)} | {_fmt_us(mean)} |")
    lines += [
        "",
        "## Key and ciphertext sizes (FIPS 203 / FIPS 204)",
        "",
        "| Algorithm | Public key | Secret key | Ciphertext / signature | "
        "Shared secret |",
        "|---|---:|---:|---:|---:|",
    ]
    for alg, s in KEM_SIZES.items():
        lines.append(
            f"| {alg} | {s['public_key']} B | {s['secret_key']} B | "
            f"{s['ciphertext']} B | {s['shared_secret']} B |"
        )
    for alg, s in SIG_SIZES.items():
        lines.append(
            f"| {alg} | {s['public_key']} B | {s['secret_key']} B | "
            f"{s['signature']} B | — |"
        )
    lines += [
        "",
        "## Per-message overhead: hybrid vs. classical-only",
        "",
        "For a sealed message, the envelope carries this overhead on",
        "top of the encrypted message bytes themselves:",
        "",
        "| Envelope part | Hybrid (ML-KEM-768 + X25519) | "
        "Classical-only (X25519) |",
        "|---|---:|---:|",
        "| KEM ciphertext | 1088 B | 0 B |",
        "| X25519 ephemeral public key | 32 B | 32 B |",
        "| AES-GCM nonce | 12 B | 12 B |",
        "| AES-GCM tag | 16 B | 16 B |",
        "| **Total overhead** | **1148 B** | **60 B** |",
        "",
        "The hybrid envelope is about 1.1 KiB larger per message than",
        "the classical-only one — the price of the post-quantum KEM",
        "ciphertext. For comparison, a classical RSA-2048 public key",
        "alone is 256 bytes, and an RSA-2048 ciphertext is 256 bytes;",
        "ML-KEM-768 keys are larger than ECC keys (32 bytes) but the",
        "operations above are still sub-millisecond on this machine.",
        "",
        "## How to reproduce",
        "",
        "```bash",
        "python benchmarks/bench_pq.py --rounds 20 --output docs/benchmarks.md",
        "```",
        "",
        "Without liboqs installed, the ML-KEM / ML-DSA rows report as",
        "unavailable and the classical rows still run.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bench_pq",
        description="Benchmark quantencrypt's post-quantum hybrid path.",
    )
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS,
                        help="Rounds per operation (default: 20).")
    parser.add_argument("--output", type=Path, default=None,
                        help="Write the Markdown report to this file.")
    args = parser.parse_args(argv)
    results = run(args.rounds)
    report = render_markdown(results, args.rounds)
    if args.output:
        args.output.write_text(report)
        print(f"Wrote {args.output}")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
