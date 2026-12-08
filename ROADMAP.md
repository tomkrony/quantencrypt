# quantencrypt — Startup Roadmap

**Vision:** Make quantum-safe encryption usable for ordinary applications —
a toolkit and, later, a service that lets developers encrypt data today
in a way that stays safe when quantum computers arrive.

**Current status (8 December 2026):** Phase 1 complete; Phase 2 not
started. The public repository now has an interactive web demo, a
plain-language explainer, example integrations, and a written
walkthrough, alongside the BB84 simulation and AES-GCM hybrid demo.
Prototype only — not audited, not production-ready.
See the disclaimer in [README.md](README.md).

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
- Add ML-KEM (Kyber, FIPS 203) key encapsulation via a vetted library
  (e.g. `liboqs` / `oqs-python`, or the `cryptography` package once it
  ships PQC support) — hybrid: ML-KEM + X25519, never PQC alone
- Add ML-DSA (Dilithium, FIPS 204) signatures for authenticity where
  needed
- Key management: generation, rotation, and secure storage guidance
- Performance benchmarks: key sizes, encapsulation / decapsulation time,
  ciphertext overhead vs. classical-only
- Replace the BB84-derived key in the demo with a real hybrid KEM, and
  keep BB84 as a simulation / education module only

Success criteria:
- Interoperability: keys and ciphertexts follow the published standards,
  not a home-grown format.
- No custom cryptographic primitives — only vetted libraries and
  standard algorithms.
- Benchmarks published in the repo.

## Phase 3 — QKD / BB84 integration and testing

**Goal:** Move BB84 from a simulation to a real, testable integration
path, without overstating what it can do.

Milestones:
- Define a clear QKD adapter interface: simulated channel, hardware
  QKD device, and cloud QKD simulator behind the same API
- Error correction and privacy amplification for the sifted key
  (currently the simulation reports QBER but does not reconcile errors)
- End-to-end tests: noisy channel, Eve detection thresholds, key-rate
  measurement
- Document the limits honestly: distance, key rate, cost, and when QKD
  is — and is not — the right answer vs. post-quantum cryptography

Success criteria:
- The same demo runs against a simulated channel and at least one real
  QKD simulator / device API with no application-code changes.
- A published threat model: what Eve can and cannot do in each mode.

## Phase 4 — Product, security audit, and go-to-market

**Goal:** A product a paying customer can trust.

Milestones:
- Productise: hosted API / SDK, per-customer keys, audit logging,
  key rotation, and revocation
- Independent third-party security audit and a public audit summary;
  fix all critical / high findings before launch
- Compliance groundwork: GDPR, relevant export controls, and
  cryptographic standards documentation
- Pricing, packaging, and a first pilot: 2–3 design partners in
  finance, healthcare, or government-adjacent sectors
- Launch: public beta, then general availability

Success criteria:
- Audit complete, findings addressed, and the “prototype” disclaimer
  removed only after the audit.
- At least 2 paying pilot customers, or a signed pilot agreement.
- A support and incident-response plan is in place before GA.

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
