# Compliance groundwork (checklist — not legal advice)

This document is groundwork, not a compliance statement. It
lists what a product in this space needs to consider, and
where this project currently stands on each item. It is not
legal advice, and it does not claim compliance with any law
or standard. For anything beyond a prototype, get advice
from a qualified lawyer and, where relevant, a compliance
specialist.

## GDPR (EU General Data Protection Regulation)

Applies when personal data of people in the EU is processed
— including, in a hosted API, the metadata around who
encrypted what, when, and for whom.

| Item | Status | Notes |
|---|---|---|
| Lawful basis for processing | Not yet determined | Depends on the product: contract, legitimate interest, or consent — decide per use case, with counsel. |
| Data minimisation | Partially addressed | The API logs actions, timestamps, and customer IDs, never plaintext or keys (see `src/quantencrypt/api.py`). Keep it that way. |
| Storage limitation / retention | Not yet defined | No retention policy for audit logs yet. Define one (e.g. 12 months, then delete) before GA. |
| Security of processing (Art. 32) | Prototype only | Encryption in transit (TLS — not yet configured) and at rest (key storage — file-based, mode 0600, prototype-grade). |
| Data subject rights | Not yet implemented | Access / erasure requests need a procedure: what data exists per customer, and how it is deleted. |
| Processor agreements | Not applicable yet | No sub-processors. Revisit when hosting is chosen. |
| Data Protection Impact Assessment | Not yet done | Required before processing high-risk personal data. Do it before any pilot handles real personal data. |

**Hard rule until the above is done: no pilot may handle
real personal data.** Pilots use test data only.

## Export controls

Cryptography is controlled in many jurisdictions. This is
the area most likely to surprise a small team, so it is
listed here early — as groundwork, not as a conclusion.

- **EU dual-use (Regulation (EU) 2021/821):** cryptographic
  software and technology can be controlled. The open-source
  library is likely to fall under the general exemptions for
  publicly available software, but that must be confirmed
  with counsel for each release and each destination.
- **US EAR (Export Administration Regulations):** similar
  controls, with a notification / classification process
  (e.g. ENC) for certain encryption products. Confirm before
  selling to US customers or hosting in the US.
- **Wassenaar Arrangement:** the multilateral basis for both
  of the above; controls change, so re-check at launch.
- **Sanctions:** screen customers and destinations against
  applicable sanctions lists before any sale.

**Status:** none of this has been confirmed with counsel.
Do not sell or ship the hosted API across borders until it
has been. The library's MIT licence does not, by itself,
settle export-control questions.

## Cryptographic standards

| Standard | What it covers | Status in this project |
|---|---|---|
| FIPS 203 (ML-KEM) | Key encapsulation | Used via liboqs (`src/quantencrypt/pq.py`); KAT-verified (`benchmarks/verify_kat.py`) |
| FIPS 204 (ML-DSA) | Digital signatures | Used via liboqs (`src/quantencrypt/signatures.py`) |
| FIPS 205 (SLH-DSA) | Stateless hash-based signatures | Not yet used; consider for long-term signatures |
| NIST SP 800-56C / hybrid guidance | Hybrid key establishment | Followed in spirit: ML-KEM + X25519 combined with HKDF (see `src/quantencrypt/hybrid_kem.py`) |
| FIPS 140-3 | Validated cryptographic modules | Not claimed. liboqs and `cryptography` are not FIPS-validated modules in this configuration, and this project does not claim otherwise |
| ETSI / ISO QKD standards | QKD terminology and security | QKD here is a simulation; no standards claim is made for it |

Do not claim FIPS validation, Common Criteria certification,
or any other certification. None has been obtained.

## Other groundwork

- **Terms of service / privacy policy:** not yet written.
  Required before any paying customer.
- **Responsible disclosure / security.txt:** not yet set
  up. A security contact address and a vulnerability
  disclosure policy are needed before public beta.
- **Open-source licence compliance:** the library is MIT
  (see `LICENSE`). Dependencies: `cryptography` (Apache 2.0 /
  BSD), liboqs (MIT), FastAPI (MIT), uvicorn (BSD),
  httpx (BSD). Check licences on every dependency change.
- **Accessibility / language:** docs are English-only for
  now; note this as a limitation for German/EU public-sector
  pilots.

## What "done" looks like

Compliance groundwork is done when: a lawyer has reviewed
the GDPR and export-control positions, a retention policy
and a DPIA template exist, terms and a privacy policy are
published, and a security contact is live. None of that has
happened yet. This document is the checklist, not the
evidence.
