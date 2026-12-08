# Benchmarks

> Prototype note: quantencrypt is a research / demo prototype,
> not audited and not production-ready. Timings below are
> indicative measurements from one machine, not guarantees.
> Re-run with `python benchmarks/bench_pq.py` to reproduce them.

## Environment

- Python: 3.12.3 (Linux 7.0.0-44-generic, x86_64)
- liboqs: 0.13.0
- Rounds per operation: 20 (median reported)

## Operation timings

| Operation | Median | Mean |
|---|---:|---:|
| ml-kem-768 keygen | 34.4 us | 37.8 us |
| ml-kem-768 encaps | 35.4 us | 38.5 us |
| ml-kem-768 decaps | 40.5 us | 43.8 us |
| ml-dsa-65 keygen | 122.1 us | 131.5 us |
| ml-dsa-65 sign | 307.3 us | 350.2 us |
| ml-dsa-65 verify | 113.0 us | 119.6 us |
| x25519 keygen | 41.9 us | 253.8 us |
| x25519 ecdh | 136.3 us | 150.5 us |
| ed25519 keygen | 45.4 us | 48.2 us |
| ed25519 sign | 83.0 us | 94.7 us |
| ed25519 verify | 141.0 us | 146.1 us |
| hkdf combine (pq+classical) | 6.2 us | 10.4 us |
| aes-256-gcm encrypt 1 KiB | 6.6 us | 11.4 us |
| aes-256-gcm decrypt 1 KiB | 2.6 us | 4.0 us |
| aes-256-gcm encrypt 1 MiB | 4.73 ms | 4.79 ms |
| hybrid seal (ml-kem+ecdhe+aes, 1 KiB) | 150.9 us | 162.3 us |
| hybrid open (ml-kem+ecdhe+aes, 1 KiB) | 147.2 us | 169.0 us |
| classical-only seal (x25519+aes, 1 KiB) | 110.9 us | 117.2 us |

## Key and ciphertext sizes (FIPS 203 / FIPS 204)

| Algorithm | Public key | Secret key | Ciphertext / signature | Shared secret |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 800 B | 1632 B | 768 B | 32 B |
| ML-KEM-768 | 1184 B | 2400 B | 1088 B | 32 B |
| ML-KEM-1024 | 1568 B | 3168 B | 1568 B | 32 B |
| ML-DSA-44 | 1312 B | 2560 B | 2420 B | — |
| ML-DSA-65 | 1952 B | 4032 B | 3309 B | — |
| ML-DSA-87 | 2592 B | 4896 B | 4627 B | — |

## Per-message overhead: hybrid vs. classical-only

For a sealed message, the envelope carries this overhead on
top of the encrypted message bytes themselves:

| Envelope part | Hybrid (ML-KEM-768 + X25519) | Classical-only (X25519) |
|---|---:|---:|
| KEM ciphertext | 1088 B | 0 B |
| X25519 ephemeral public key | 32 B | 32 B |
| AES-GCM nonce | 12 B | 12 B |
| AES-GCM tag | 16 B | 16 B |
| **Total overhead** | **1148 B** | **60 B** |

The hybrid envelope is about 1.1 KiB larger per message than
the classical-only one — the price of the post-quantum KEM
ciphertext. For comparison, a classical RSA-2048 public key
alone is 256 bytes, and an RSA-2048 ciphertext is 256 bytes;
ML-KEM-768 keys are larger than ECC keys (32 bytes) but the
operations above are still sub-millisecond on this machine.

## How to reproduce

```bash
python benchmarks/bench_pq.py --rounds 20 --output docs/benchmarks.md
```

Without liboqs installed, the ML-KEM / ML-DSA rows report as
unavailable and the classical rows still run.
