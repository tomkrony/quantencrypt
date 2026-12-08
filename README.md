# quantencrypt

Quantum-safe encryption toolkit — post-quantum cryptography for modern applications

> **Prototype disclaimer — please read first:** This is a research / demo
> prototype, not production-ready software. It is not audited, not
> certified, and not unbreakable. Do not use it to protect real secrets,
> personal data, or production systems. The BB84 simulation is a teaching
> model of quantum key distribution, not a real quantum channel, and the
> hybrid encryption demo uses standard AES-GCM with a locally derived key —
> it does not yet use a standardised post-quantum KEM such as ML-KEM
> (Kyber). See [ROADMAP.md](ROADMAP.md) for what is planned and what is
> explicitly out of scope.

## What it does

`quantencrypt` is the starting point for a startup around quantum-safe
encryption. It currently provides:

- **BB84 quantum key distribution simulation** (`src/quantencrypt/bb84.py`):
  Alice and Bob exchange a sifted key over a simulated quantum channel,
  with optional eavesdropper (Eve) detection via the quantum bit error
  rate (QBER).
- **Hybrid encryption** (`src/quantencrypt/hybrid.py`): AES-256-GCM
  encryption and decryption, with a key derived from the BB84 sifted key
  (SHA-256 key derivation). This is the hybrid pattern the product will
  build on: a quantum / post-quantum key exchange, plus a classical
  authenticated cipher for the data itself.
- **A CLI demo** (`src/quantencrypt/cli.py`) that runs BB84, derives a key,
  encrypts a message, and decrypts it again, so the whole loop can be
  seen end to end.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
# or, without the dev extras:
pip install -e .

# Run the demo (seeded, reproducible)
python -m quantencrypt.cli demo --bits 256 --seed 42

# Run the demo with an eavesdropper
python -m quantencrypt.cli demo --bits 256 --seed 42 --eavesdropper

# Run the tests
pytest
```

Requires Python 3.9+ and the `cryptography` package.

## Project layout

```text
.
├── README.md
├── ROADMAP.md
├── LICENSE
├── pyproject.toml
├── src/
│   └── quantencrypt/
│       ├── __init__.py
│       ├── bb84.py        # BB84 QKD simulation
│       ├── hybrid.py      # AES-GCM hybrid encryption
│       └── cli.py         # CLI demo
└── tests/
    ├── test_bb84.py
    └── test_hybrid.py
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) — Phase 0 Foundation (now), Phase 1 MVP demo,
Phase 2 Post-quantum hybrid encryption, Phase 3 QKD / BB84 integration and
testing, Phase 4 Product, security audit, and go-to-market.

## Contributing

Issues and pull requests are welcome. Please do not submit production
cryptography claims, and do not remove the prototype disclaimer above
until the code has had an independent security audit.

## License

MIT — see [LICENSE](LICENSE).
