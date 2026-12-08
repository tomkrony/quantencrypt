# quantencrypt

Quantum-safe encryption toolkit — post-quantum cryptography for modern applications

> **Prototype disclaimer — please read first:** This is a research / demo
> prototype, not production-ready software. It is not audited, not
> certified, and not unbreakable. Do not use it to protect real secrets,
> personal data, or production systems. The BB84 simulation is a teaching
> model of quantum key distribution, not a real quantum channel. The
> post-quantum key exchange is real — ML-KEM-768 + X25519 via the
> vetted liboqs library — but the code around it has not been audited.
> See [ROADMAP.md](ROADMAP.md) for what is planned and what is
> explicitly out of scope, and [docs/pqc-status.md](docs/pqc-status.md)
> for exactly what is real and what is not.

## What it does

`quantencrypt` is the starting point for a startup around quantum-safe
encryption. It currently provides:

- **BB84 quantum key distribution simulation** (`src/quantencrypt/bb84.py`):
  Alice and Bob exchange a sifted key over a simulated quantum channel,
  with optional eavesdropper (Eve) detection via the quantum bit error
  rate (QBER). Education only — it is not in the real key-exchange path.
- **Post-quantum hybrid key exchange** (`src/quantencrypt/pq.py`,
  `hybrid_kem.py`): real **ML-KEM-768** (FIPS 203) encapsulation via
  the vetted liboqs library, combined with **X25519** via HKDF-SHA256
  into a 256-bit key — hybrid, never PQC alone. Needs a system
  liboqs; see [docs/pqc-status.md](docs/pqc-status.md).
- **Digital signatures** (`src/quantencrypt/signatures.py`):
  **ML-DSA-65** (FIPS 204) via liboqs, plus Ed25519 as a classical
  interim. ML-DSA is the post-quantum one; Ed25519 is not.
- **Key management** (`src/quantencrypt/keymgmt.py`): generate, store
  (secret files mode 0600), and rotate key bundles, with a grace
  period so messages sealed to old keys still open. Storage guidance
  in [docs/key-management.md](docs/key-management.md).
- **Hybrid encryption** (`src/quantencrypt/hybrid.py`): AES-256-GCM
  encryption and decryption. This is the hybrid pattern the product
  builds on: a quantum / post-quantum key exchange, plus a classical
  authenticated cipher for the data itself.
- **QKD channel adapters** (`src/quantencrypt/qkd.py`): one
  `QuantumChannel` interface with a `SimulatedChannel` and a
  `CloudSimulatorChannel` stub (same API, no network calls),
  plus Cascade-style error correction and HKDF privacy
  amplification for the sifted key. The BB84 simulation stays
  education-only; the real exchange is the hybrid KEM. Limits
  are documented honestly in `docs/qkd-limits.md`.
- **Prototype API and SDK** (`src/quantencrypt/api.py`,
  `src/quantencrypt/sdk.py`): a FastAPI service with
  per-customer API keys, encrypt/decrypt endpoints, audit
  logging, key rotation and revocation — prototype scaffolding,
  not a product. No audit has been completed; see
  `docs/audit-readiness.md`, `docs/go-to-market.md`, and
  `docs/compliance.md`.
- **A CLI demo** (`src/quantencrypt/cli.py`): `quantencrypt demo` runs
  the BB84 simulation; `quantencrypt hybrid` runs the real exchange —
  ML-KEM + X25519 key agreement, AES-256-GCM encryption, and
  signatures — end to end; `quantencrypt qkd` runs a key
  exchange over a QKD channel adapter; `quantencrypt api`
  starts the prototype API server.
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

The browser demo is the BB84 *simulation* for teaching. The real
post-quantum exchange runs on the command line (below) — WebCrypto
has no ML-KEM yet.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
# or, without the dev extras:
pip install -e .

# Post-quantum parts need a system liboqs — see docs/pqc-status.md
# (build from source, or: brew install liboqs).
# Without it, the hybrid demo runs the classical-only X25519 path
# and says so; nothing pretends to be post-quantum.

# Run the real hybrid demo: ML-KEM + X25519 -> AES-256-GCM
python -m quantencrypt.cli hybrid

# Run the BB84 simulation demo (education only)
python -m quantencrypt.cli demo --bits 256 --seed 42

# Run the demo with an eavesdropper
python -m quantencrypt.cli demo --bits 256 --seed 42 --eavesdropper

# Run the tests
pytest

# Run the benchmarks (writes docs/benchmarks.md)
python benchmarks/bench_pq.py --output docs/benchmarks.md

# Run a QKD key exchange over a channel adapter
python -m quantencrypt.cli qkd --bits 1024 --seed 42
python -m quantencrypt.cli qkd --bits 1024 --seed 42 --noise 0.02
python -m quantencrypt.cli qkd --bits 1024 --seed 42 --eavesdropper  # aborts
python -m quantencrypt.cli qkd --channel cloud --bits 1024 --seed 42
```

Requires Python 3.9+ and the `cryptography` package.

## Prototype API

The API is prototype scaffolding, not a product: per-customer
API keys, audit logging, rotation and revocation — but no
audit, no rate limiting, and no TLS here (run it behind a
TLS-terminating proxy). Do not use it with real secrets.

```bash
pip install -e ".[api]"

# Start the server (it prints a generated admin key — keep it secret)
quantencrypt api --host 127.0.0.1 --port 8000

# In another shell: check health, then create a customer (admin)
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/v1/customers \
  -H "X-Admin-Key: <admin key>" -H "Content-Type: application/json" \
  -d '{"name": "acme"}'
# The response contains an API key, shown exactly once. Use it:
curl -X POST http://127.0.0.1:8000/v1/encrypt \
  -H "X-API-Key: <api key>" -H "Content-Type: application/json" \
  -d '{"plaintext": "Hello, quantum-safe world!"}'
```

Or use the SDK:

```python
from quantencrypt.sdk import QuantEncryptClient

with QuantEncryptClient("http://127.0.0.1:8000", api_key="qk_...") as client:
    envelope = client.encrypt("Hello, quantum-safe world!")
    print(client.decrypt(envelope))
```

Note: the SDK sends plaintext to the server for encryption —
that is exactly why this API is a prototype. A production
SDK would seal messages client-side. See
`docs/audit-readiness.md`.

## Examples

```bash
# Encrypt a file with the real hybrid KEM (ML-KEM + X25519, needs liboqs)
python examples/encrypt_file_pq.py genkeys keys/alice
python examples/encrypt_file_pq.py encrypt keys/alice notes.txt notes.txt.qe
python examples/encrypt_file_pq.py decrypt keys/alice notes.txt.qe notes-restored.txt
python examples/encrypt_file_pq.py rotate keys/alice   # old files still decrypt

# Encrypt a file with a BB84-derived key (seeded, reproducible) — simulation only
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
├── benchmarks/
│   ├── bench_pq.py     # Performance benchmarks (ML-KEM, ML-DSA, X25519, AES-GCM)
│   └── verify_kat.py  # Verifies the liboqs binding against the ML-KEM-768 KAT
├── demo/
│   └── index.html     # Interactive BB84 web demo (self-contained, simulation)
├── docs/
│   ├── audit-readiness.md  # What an audit would cover; NO audit done yet
│   ├── benchmarks.md  # Measured benchmark results
│   ├── compliance.md  # GDPR / export controls / standards — groundwork only
│   ├── explainer.md   # "What breaks, what doesn't"
│   ├── go-to-market.md  # Pricing, packaging, pilot plan — draft, no customers
│   ├── key-management.md  # Generation, rotation, storage guidance
│   ├── pqc-status.md  # What is real post-quantum, what is not, how to install liboqs
│   ├── qkd-limits.md  # QKD limits: distance, key rate, cost, QKD vs PQC
│   └── walkthrough.md # 2-minute written demo walkthrough
├── examples/
│   ├── encrypt_file.py    # Encrypt/decrypt a file (BB84-derived key, simulation)
│   ├── encrypt_file_pq.py # Encrypt/decrypt a file (real hybrid ML-KEM + X25519)
│   └── encrypt_message.py # Encrypt/decrypt a chat message
├── src/
│   └── quantencrypt/
│       ├── __init__.py
│       ├── api.py         # Prototype FastAPI service (per-customer keys, audit log)
│       ├── sdk.py         # Python SDK client for the prototype API
│       ├── bb84.py        # BB84 QKD simulation (education only)
│       ├── hybrid.py      # AES-GCM hybrid encryption
│       ├── hybrid_kem.py  # ML-KEM + X25519 hybrid key exchange, envelopes
│       ├── keymgmt.py     # Key generation, storage, rotation
│       ├── pq.py          # liboqs backend: ML-KEM (FIPS 203), ML-DSA (FIPS 204)
│       ├── qkd.py         # QKD channel adapters, reconciliation, privacy amplification
│       ├── signatures.py  # ML-DSA and Ed25519 signatures
│       └── cli.py         # CLI: `demo`, `hybrid`, `qkd`, `api`
└── tests/
    ├── test_api.py
    ├── test_bb84.py
    ├── test_cli_hybrid.py
    ├── test_examples.py
    ├── test_examples_pq.py
    ├── test_demo.py
    ├── test_hybrid.py
    ├── test_hybrid_kem.py
    ├── test_keymgmt.py
    ├── test_pq.py
    ├── test_qkd.py
    ├── test_sdk.py
    └── test_signatures.py
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) — Phase 0 Foundation, Phase 1 MVP demo,
Phase 2 Post-quantum hybrid encryption (complete), Phase 3 QKD / BB84
integration and testing (complete — simulation and adapters only,
no real hardware), Phase 4 Product scaffolding (complete as a
prototype; audit, pilots, and launch explicitly **not** done).

## Contributing

Issues and pull requests are welcome. Please do not submit production
cryptography claims, and do not remove the prototype disclaimer above
until the code has had an independent security audit.

## License

MIT — see [LICENSE](LICENSE).
