# quantencrypt — Startup Roadmap

**Vision:** Make quantum-safe encryption usable for ordinary applications —
a toolkit and, later, a service that lets developers encrypt data today
in a way that stays safe when quantum computers arrive.

**Current status (8 December 2026):** Phases 3 and 4 complete as
*buildable scaffolding*. The repository now also has a QKD channel
adapter interface with error correction and privacy amplification
(simulation only — no real hardware), and a prototype FastAPI
service with SDK, per-customer keys, audit logging, rotation and
revocation, plus go-to-market, compliance, and audit-readiness
docs. Prototype only — **no audit has been completed, no pilot
customers exist, and nothing has launched**. See the disclaimer
in [README.md](README.md).

---

## Phase 0 — Foundation (now)

**Goal:** A credible, honest starting point that other people can run,
read, and build on.

Milestones:
- [x] Public repository `tomkrony/quantencrypt` with README and licence
- [x] BB84 simulation with seeded reproducibility and QBER reporting
- [x] AES-GCM hybrid encryption module with encrypt / decrypt / key
      generation
- [x] CLI demo showing the full BB84 → key derivation → encrypt →
      decrypt loop
- [x] Pytest suite for BB84 and hybrid encryption
- [ ] CI (GitHub Actions): lint, type-check, and tests on every push

Success criteria:
- `pip install -e .` then `python -m quantencrypt.cli demo` works on a
  clean machine in under 5 minutes.
- `pytest` passes.
- Every cryptographic claim in the README is accurate and the prototype
  disclaimer is visible.

## Phase 1 — MVP demo

**Goal:** A demo someone can try in a browser or a single command and
immediately understand the value.

Milestones:
- [x] Interactive demo: BB84 key exchange with a live QBER chart, Eve on/off
  toggle, and an encrypted message round-trip (`demo/index.html`)
- [x] A short explainer: “What breaks, what doesn’t” — RSA/ECC vs. AES and
  post-quantum KEMs, in plain language (`docs/explainer.md`)
- [x] Example integrations: encrypt a file, encrypt a chat message
  (`examples/encrypt_file.py`, `examples/encrypt_message.py`)
- [x] Basic telemetry-free usage docs and a 2-minute walkthrough —
  written walkthrough (`docs/walkthrough.md`) instead of a video / GIF,
  by decision: no video was produced

Success criteria:
- [ ] 10 people outside the project can run the demo without help and explain
  back what QBER means. — Not yet met; needs outside testers.
- [ ] At least 3 inbound questions / issues from developers or potential users.
  — Not yet met; needs public feedback.

## Phase 2 — Post-quantum hybrid encryption

**Goal:** Replace the simulated key exchange with real, standardised
post-quantum cryptography, in hybrid mode.

Milestones:
- [x] Add ML-KEM (Kyber, FIPS 203) key encapsulation via a vetted
      library — hybrid: ML-KEM + X25519, never PQC alone
      (`src/quantencrypt/pq.py` loads system liboqs 0.13.0 via
      `ctypes`; `src/quantencrypt/hybrid_kem.py` combines the ML-KEM
      and X25519 shared secrets with HKDF-SHA256). Note: the
      `oqs-python` PyPI bindings were not used — they install liboqs
      by cloning from GitHub at import time, which is blocked in the
      build sandbox; loading a system liboqs directly is the same
      vetted C code. See `docs/pqc-status.md`.
- [x] Add ML-DSA (Dilithium, FIPS 204) signatures for authenticity
      where needed (`src/quantencrypt/signatures.py`, ML-DSA-65 via
      liboqs; Ed25519 kept as a classical interim, labelled as such)
- [x] Key management: generation, rotation, and secure storage
      guidance (`src/quantencrypt/keymgmt.py`, `docs/key-management.md`;
      secret files mode 0600, rotation with a grace period)
- [x] Performance benchmarks: key sizes, encapsulation /
      decapsulation time, ciphertext overhead vs. classical-only
      (`benchmarks/bench_pq.py`, results in `docs/benchmarks.md`)
- [x] Replace the BB84-derived key in the demo with a real hybrid
      KEM, and keep BB84 as a simulation / education module only
      (`quantencrypt hybrid` is the real exchange;
      `quantencrypt demo` is the BB84 simulation; the web demo notes
      the split)

Success criteria:
- [x] Interoperability: keys and ciphertexts follow the published
      standards, not a home-grown format. ML-KEM / ML-DSA keys are
      the raw FIPS byte strings; the envelope is JSON + base64.
      The `ctypes` binding was verified against liboqs's published
      ML-KEM-768 KAT hash (`benchmarks/verify_kat.py`).
- [x] No custom cryptographic primitives — only vetted libraries
      and standard algorithms (liboqs for ML-KEM / ML-DSA,
      `cryptography` for X25519 / Ed25519 / HKDF / AES-GCM).
- [x] Benchmarks published in the repo (`docs/benchmarks.md`).
- [ ] Interoperability demonstrated against a *second*
      implementation (e.g. another language's liboqs binding) —
      not yet done; the formats are standard, but no cross-check
      has been run. Carried as an open item, not a blocker.

## Phase 3 — QKD / BB84 integration and testing

**Goal:** Move BB84 from a simulation to a real, testable integration
path, without overstating what it can do.

Milestones:
- [x] Define a clear QKD adapter interface: simulated channel, hardware
  QKD device, and cloud QKD simulator behind the same API
  (`src/quantencrypt/qkd.py`: `QuantumChannel`,
  `SimulatedChannel`, `CloudSimulatorChannel` stub — same API,
  no network calls; no hardware adapter exists yet)
- [x] Error correction and privacy amplification for the sifted key
  (Cascade-style block-parity reconciliation, labelled
  educational, plus HKDF-SHA256 privacy amplification, with
  parity-leak accounting and abort on high QBER)
- [x] End-to-end tests: noisy channel, Eve detection thresholds, key-rate
  measurement (`tests/test_qkd.py`; `quantencrypt qkd` CLI)
- [x] Document the limits honestly: distance, key rate, cost, and when QKD
  is — and is not — the right answer vs. post-quantum cryptography
  (`docs/qkd-limits.md`, including a threat-model table)

Success criteria:
- [ ] The same demo runs against a simulated channel and at least one real
  QKD simulator / device API with no application-code changes.
  — **Not met.** The simulated channel and the cloud-simulator
  *stub* share the interface, but no real simulator or device
  backend exists yet. The stub is not a real backend.
- [x] A published threat model: what Eve can and cannot do in each mode.
  (`docs/qkd-limits.md`.)

## Phase 4 — Product, security audit, and go-to-market

**Goal:** A product a paying customer can trust.

Milestones:
- [x] Productise (prototype scaffolding): hosted API / SDK, per-customer
  keys, audit logging, key rotation, and revocation
  (`src/quantencrypt/api.py`, `src/quantencrypt/sdk.py`;
  `quantencrypt api` to run it; tests in `tests/test_api.py`
  and `tests/test_sdk.py`). Prototype only — in-memory /
  file-backed keys, single shared admin key, no rate limiting,
  no TLS in the service itself.
- [ ] Independent third-party security audit and a public audit summary;
  fix all critical / high findings before launch.
  — **Not done. No audit has been completed.** See
  `docs/audit-readiness.md` for what an audit would cover.
- [x] Compliance groundwork: GDPR, relevant export controls, and
  cryptographic standards documentation (`docs/compliance.md` —
  checklist / groundwork only, not legal advice, nothing
  confirmed with counsel).
- [x] Pricing, packaging, and a first pilot *plan*: 2–3 design partners in
  finance, healthcare, or government-adjacent sectors
  (`docs/go-to-market.md` — plan only; no partners, no
  agreements, no prices actually charged).
- [ ] Launch: public beta, then general availability.
  — **Not done.** Requires the audit, pilot feedback, and a
  support / incident-response plan (planned in
  `docs/go-to-market.md`, not yet written).

Success criteria:
- [ ] Audit complete, findings addressed, and the “prototype” disclaimer
  removed only after the audit. — **Not met; no audit.**
- [ ] At least 2 paying pilot customers, or a signed pilot agreement.
  — **Not met; no pilot customers.**
- [ ] A support and incident-response plan is in place before GA.
  — **Not met; planned, not written.**

---

## Explicitly out of scope — for now

- Claims that the code is unbreakable, quantum-proof, or production-ready
  before an audit.
- Custom / home-grown cryptographic algorithms.
- Real quantum hardware (Phase 3 is integration and testing, not building
  hardware).
- Storing or handling real user secrets in the demo.
- Medical, military, or other regulated use cases until Phase 4
  compliance work is done.

## How to use this roadmap

This is a plan, not a promise. Dates are not set until Phase 1 feedback
arrives. If a phase’s success criteria are not met, do not move on —
fix the phase, or change the plan and record why here.
