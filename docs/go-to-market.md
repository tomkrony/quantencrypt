# Go-to-market plan (draft — not a launch)

This is a plan for turning `quantencrypt` into a product, written
before any of it exists. Nothing in this document claims a
customer, a sale, a pilot agreement, or a launch date. Prices
are *proposed* starting points for discussion, not prices anyone
is paying. The prototype disclaimer stays until an independent
security audit is complete — see `docs/audit-readiness.md`.

## Who it is for

Developers and small teams who need quantum-safe encryption but
cannot run a cryptography research project. The first users are
expected to be:

1. **Software teams** shipping products with long-lived data
   (health records, financial records, legal documents) that
   must stay secret for decades — the "harvest now, decrypt
   later" case.
2. **Platform / infrastructure teams** that want a drop-in
   hybrid-encryption library and API, not a QKD hardware
   project.
3. **Regulated teams** that will soon be asked "what is your
   post-quantum plan?" by a customer, auditor, or regulator,
   and need a credible answer.

Explicitly not a first target: anyone who needs QKD hardware,
military / intelligence use, or a certified product today.
Those need Phase 4 compliance and audit work first.

## Packaging

| Package | What it is | Who it is for |
|---|---|---|
| **Library** (open source, MIT) | The `quantencrypt` Python package: hybrid ML-KEM + X25519 envelopes, ML-DSA signatures, key management, BB84 simulation for education | Developers, evaluators, contributors |
| **Hosted API** (prototype in `src/quantencrypt/api.py`) | Per-customer API keys, encrypt/decrypt endpoints, audit logging, rotation, revocation; Python SDK in `src/quantencrypt/sdk.py` | Teams that want encryption as a service instead of a library |
| **Pilot programme** (not started) | Guided onboarding, a named contact, and a feedback loop with 2–3 design partners | Early adopters who will shape the product |

The library stays open source. The hosted API is the
commercial product. That split is deliberate: the crypto
should be inspectable, and the service is what customers pay
for (hosting, key management, support, audit).

## Pricing (proposed, not yet charged)

| Tier | Proposed price | Includes |
|---|---|---|
| **Demo / free** | €0 | Library, interactive demo, docs. No hosted API, no support. |
| **Pilot** | €0 during the pilot, then by agreement | Hosted API for one project, named contact, feedback sessions. Limited to 2–3 partners. |
| **Starter** | €99 / month (proposed) | Hosted API, 1 project, standard support, audit log access. |
| **Team** | €499 / month (proposed) | Hosted API, up to 5 projects, key rotation / revocation SLAs, priority support. |
| **Custom** | By agreement | Dedicated deployment, compliance documentation, design-partner terms. |

These numbers are placeholders for the first pricing
conversation. They must be validated against what pilot
partners will actually pay before any launch. Do not quote
them to a customer as if they were live prices.

## First pilot plan (2–3 design partners)

Sectors, in priority order: **finance** (long-lived records,
clear regulatory pressure), **healthcare** (long-lived
records, strong privacy duties), **government-adjacent**
(public-sector suppliers with procurement requirements).

Pilot criteria for a partner:

- Has data that must stay secret for 10+ years.
- Has a named technical contact who can spend ~2 hours/week
  for 4–6 weeks.
- Is willing to give written feedback and to be a reference
  (anonymised if needed) if the pilot goes well.
- Understands this is a prototype: no audit yet, no
  production SLA, no handling of real patient / financial
  secrets until the audit is done.

Pilot shape (4–6 weeks each):

1. **Week 1:** onboarding call, install the library, run the
   demo and the hybrid example against test data.
2. **Weeks 2–4:** integrate the hosted API (prototype) into
   one non-production workflow; weekly feedback call.
3. **Week 5:** review — what worked, what was confusing, what
   is missing, what would they pay for?
4. **Week 6:** written pilot report (internal) and a joint
   decision: continue to a paid pilot, pause, or stop.

Success for the pilot phase is **not** revenue. It is:
2–3 completed pilots, a written report per pilot, and a
clear answer to "what would you pay for, and what is
missing?" If no partner will pay, that is a finding, not a
failure — record it and change the plan.

## Launch sequence (not started)

1. **Private beta** — after the audit (see
   `docs/audit-readiness.md`) and after at least one pilot
   completes. Invite-only, hosted API only, no public claims
   beyond what the audit supports.
2. **Public beta** — after private-beta feedback is addressed.
   Public pricing, public docs, public status page.
3. **General availability** — after the support and
   incident-response plan is in place (see below), the audit
   findings are fixed, and at least 2 paying pilot customers
   (or signed pilot agreements) exist.

None of these stages has happened. Do not announce any of
them until the stage before it is genuinely complete.

## Support and incident response (required before GA)

- **Support:** a public contact address, a documented
  response-time target per tier, and a status page. Not yet
  in place.
- **Incident response:** a written plan covering: a
  vulnerability in a dependency (liboqs, `cryptography`),
  a vulnerability in this code, a suspected key compromise,
  and a break of ML-KEM or ML-DSA. For each: who decides,
  how customers are told, how keys are rotated, and how a
  fix is shipped. Not yet written — it is a Phase 4
  deliverable, and GA must wait for it.
- **Key compromise procedure:** revoke the affected API keys
  and key bundles, rotate, notify affected customers, and
  publish what happened. The API already has revoke/rotate
  endpoints (`src/quantencrypt/api.py`); the *procedure*
  around them is not yet written.

## What would change this plan

Pilot feedback, audit findings, or a change in the NIST
post-quantum standards. If the pilots say the hosted API is
not what they want, the product should become the library
plus support — and this document should be rewritten to say
so, with the reasons recorded.
