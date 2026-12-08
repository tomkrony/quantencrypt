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
- **An interactive web demo** (`demo/index.html`): BB84 in the browser
  with a live QBER chart, an Eve on/off toggle, and a real AES-GCM
  encrypt/decrypt round-trip via WebCrypto. No server, no telemetry.
- **Example integrations** (`examples/`): encrypt a file
  (`encrypt_file.py`) and encrypt a chat message (`encrypt_message.py`).
- **Plain-language docs** (`docs/`): "What breaks, what doesn't"
  (`explainer.md`) and a 2-minute written walkthrough of the demo
  (`walkthrough.md`).

## Interactive demo

Serve the repository locally and open the demo (WebCrypto needs a
secure context, so serve it rather than opening the file directly):

```bash
python3 -m http.server 8000
# then open http://localhost:8000/demo/
```

Run a key exchange with Eve off (QBER near 0%), turn Eve on and watch
QBER jump to about 25%, then run clean again and encrypt a message.
A written step-by-step walkthrough is in
[docs/walkthrough.md](docs/walkthrough.md).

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

## Examples

```bash
# Encrypt a file with a BB84-derived key (seeded, reproducible)
python examples/encrypt_file.py encrypt notes.txt notes.txt.qe --seed 42
python examples/encrypt_file.py decrypt notes.txt.qe notes-restored.txt --seed 42

# Or with a fresh random key saved to a key file (keep it secret)
python examples/encrypt_file.py encrypt notes.txt notes.txt.qe --key-file my.key
python examples/encrypt_file.py decrypt notes.txt.qe notes-restored.txt --key-file my.key

# Encrypt a chat message and print a JSON envelope
python examples/encrypt_message.py send --from alice --seed 42 "Meet at 18:00"
python examples/encrypt_message.py receive --seed 42 '<envelope JSON>'
```

No telemetry is collected anywhere in this project — the demo, the CLI,
and the examples all run locally.

## Project layout

```text
.
├── README.md
├── ROADMAP.md
├── LICENSE
├── pyproject.toml
├── demo/
│   └── index.html     # Interactive BB84 web demo (self-contained)
├── docs/
│   ├── explainer.md   # "What breaks, what doesn't"
│   └── walkthrough.md # 2-minute written demo walkthrough
├── examples/
│   ├── encrypt_file.py    # Encrypt/decrypt a file
│   └── encrypt_message.py # Encrypt/decrypt a chat message
├── src/
│   └── quantencrypt/
│       ├── __init__.py
│       ├── bb84.py        # BB84 QKD simulation
│       ├── hybrid.py      # AES-GCM hybrid encryption
│       └── cli.py         # CLI demo
└── tests/
    ├── test_bb84.py
    ├── test_hybrid.py
    ├── test_examples.py
    └── test_demo.py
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
