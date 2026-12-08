# Audit readiness — what an audit would cover

> **Status, stated plainly: NO independent security audit
> has been completed.** No auditor has reviewed this code,
> no audit report exists, and no audit summary can be
> published yet. The prototype disclaimer in README.md stays
> until an audit is complete *and* its critical and high
> findings are fixed. Do not remove it, and do not claim
> otherwise — in the repository, in marketing, or to a
> customer.

This document exists so that, when an audit is commissioned,
the project is ready for it — and so that nobody mistakes
preparation for completion.

## What an independent third-party audit would cover

An audit of this project would need to cover, at minimum:

1. **Cryptographic design**
   - The hybrid construction (ML-KEM-768 + X25519 combined
     with HKDF-SHA256) — is the combination sound, and is
     the HKDF info string binding adequate?
   - Envelope format (JSON + base64) — versioning, field
     validation, and failure modes on malformed input.
   - Key derivation and privacy amplification — HKDF use,
     salt/info handling, and output-length accounting.
   - The educational reconciliation in `qkd.py` — parity
     leakage accounting, convergence behaviour, and the
     abort conditions. (An auditor would be expected to
     find this the weakest part; it is labelled educational
     for that reason.)

2. **Cryptographic implementation**
   - Correct use of liboqs via `ctypes` (`pq.py`): buffer
     sizes, error handling, and what happens when liboqs
     is absent or a different version.
   - Correct use of `cryptography` (AES-GCM nonces, X25519
     key handling, HKDF parameters, Ed25519 / ML-DSA
     signature verification).
   - Randomness: every place a key, nonce, or seed is
     generated, and whether system randomness
     (`os.urandom` / `secrets`) is used instead of a
     seeded generator outside tests and demos.

3. **Key management**
   - Generation, storage (mode 0600 files), rotation with
     a grace period, and revocation (`keymgmt.py`,
     `api.py`).
   - What happens to old keys after rotation, and how a
     compromised key is handled.

4. **The prototype API and SDK**
   - Authentication (API keys hashed with SHA-256; admin
     key as a single shared secret), authorisation
     boundaries between customers, and the audit log
     (what is logged, what is *not* logged — plaintext
     and keys must never appear).
   - Input validation on every endpoint, error handling
     that does not leak internals, and the absence of
     rate limiting / TLS (both must be addressed before
     any production use).

5. **Supply chain**
   - Dependencies (`cryptography`, liboqs, FastAPI,
     uvicorn, httpx) — versions, known vulnerabilities,
     and how updates are tracked.
   - Build and release process — how a release is cut,
     and whether the code in the repository is the code
     that was tested.

6. **QKD simulation boundaries**
   - That the simulation is clearly separated from the
     real key-exchange path, and that no claim about real
     quantum hardware rests on it.

## Checklist — getting ready for an audit

- [ ] Threat model written down (see `docs/qkd-limits.md`
      for QKD; a product-wide threat model is still missing).
- [ ] All cryptographic claims in README/docs verified
      against the code (done for Phase 2 claims; re-check
      after Phases 3–4).
- [ ] Test suite green, including the new QKD and API
      tests (`pytest` — 77 tests after Phase 2; more after
      Phases 3–4).
- [ ] No secrets, API keys, or key material committed to
      the repository (check with a secret scanner before
      commissioning an audit).
- [ ] Dependency versions pinned or recorded, with a
      vulnerability-scanning step (not yet set up).
- [ ] CI running tests on every push (Phase 0 item, still
      open).
- [ ] Auditor selected and scope agreed (not yet done).
- [ ] Audit performed (not yet done).
- [ ] Audit report received (not yet done).
- [ ] Critical and high findings fixed and re-tested
      (not yet done).
- [ ] Public audit summary published (not yet done).
- [ ] Prototype disclaimer removed — **only after all of
      the above** (not yet done).

## What happens after an audit

- Fix every critical and high finding before launch; fix
  medium findings or record a reasoned decision not to.
- Publish a public summary (not necessarily the full
  report) — what was audited, when, by whom, and what was
  found and fixed.
- Re-audit after any material change to the cryptographic
  design, and periodically (at least annually) once the
  product is live.
- Keep the audit summary up to date; a stale audit is
  worse than no audit, because it invites false confidence.

## What this document is not

It is not an audit, an audit report, a security guarantee,
or evidence of compliance. It is a plan for getting an
audit. Anyone who cites it as proof that the code is secure
is misreading it.
