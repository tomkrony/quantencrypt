# What breaks, what doesn't — quantum computing and encryption, in plain language

> Prototype note: quantencrypt is a research / demo prototype. It is not
> audited, not certified, and not production-ready. Nothing here is
> unbreakable, and this explainer is not security advice.

## The short version

- **Public-key encryption (RSA, ECC) is the part at risk.** A large enough
  quantum computer could break it. That is the problem post-quantum
  cryptography is being built to fix.
- **Symmetric encryption (AES) is not broken the same way.** A quantum
  computer makes it weaker, but AES-256 still has a large safety margin.
- **"Quantum-safe" does not mean "unbreakable".** It means: built on
  problems we currently believe even a quantum computer cannot solve
  efficiently. That belief could change, which is why standards, audits,
  and hybrid designs matter.

## What is encryption actually doing?

When you send a message, two different jobs happen:

1. **Agreeing on a secret key** without anyone else learning it. This is
   the job of *public-key* cryptography (also called asymmetric
   cryptography). You publish a public key; anyone can use it to lock a
   message for you, but only your private key opens it.
2. **Locking the message itself** with that key. This is the job of
   *symmetric* cryptography: the same key locks and unlocks.

Most real systems use both: public-key cryptography to agree on a key,
symmetric cryptography to encrypt the actual data. quantencrypt follows
that hybrid pattern.

## What breaks: RSA and ECC

RSA and ECC (elliptic-curve cryptography) are the public-key systems
behind most of the internet today — HTTPS, email, software updates,
messaging apps.

They work because two maths problems are very hard for ordinary
computers:

- RSA: given a huge number that is the product of two primes, find the
  primes (factoring).
- ECC: given two points on a curve, find how many times one was added
  to itself to get the other (the discrete logarithm problem).

In 1994, Peter Shor showed that a quantum computer could solve both
problems efficiently. That is Shor's algorithm. It does not mean anyone
can do it today — it needs a large, stable, error-corrected quantum
computer that does not exist yet, and building one is a huge engineering
challenge. But the maths is real, and data encrypted today could be
stored now and decrypted later, once such a machine exists. That
"harvest now, decrypt later" risk is why people are moving now, before
the machines arrive.

**So: RSA and ECC, as used today, are not quantum-safe.** They will
need to be replaced for long-lived secrets.

## What doesn't break the same way: AES

AES is the symmetric cipher that locks the actual data. A quantum
computer does not break it with Shor's algorithm, because AES is not
based on factoring or discrete logarithms.

There is a different quantum algorithm, Grover's algorithm, that speeds
up searching through keys. Roughly, it halves the effective key length:
AES-128 behaves more like a 64-bit key against a quantum attacker, and
AES-256 behaves more like a 128-bit key. A 128-bit effective key is
still far beyond any feasible brute-force search.

**So: AES-256 is currently considered quantum-safe in practice.**
AES-128 is weaker in this picture, which is one reason new systems use
AES-256. This is also why quantencrypt uses AES-256-GCM for the data
itself.

## What replaces RSA and ECC: post-quantum KEMs

A KEM (key encapsulation mechanism) is the post-quantum replacement for
the "agree on a secret key" job. Instead of factoring, it is based on
maths problems that are believed to be hard even for quantum computers —
for example, finding short vectors in high-dimensional lattices.

The standardised ones, published by NIST in 2024, are:

- **ML-KEM (formerly Kyber, FIPS 203)** — for agreeing on a key. This
  is the main replacement for RSA/ECC key exchange.
- **ML-DSA (formerly Dilithium, FIPS 204)** — for digital signatures,
  i.e. proving who sent something.
- **SLH-DSA (formerly SPHINCS+, FIPS 205)** — signatures based on hash
  functions, as a backup with different assumptions.

"Standardised" matters: it means the algorithms went through years of
public scrutiny, and implementations can be tested against each other.
quantencrypt's Phase 2 uses ML-KEM, from the vetted liboqs library,
in hybrid mode — ML-KEM *plus* a classical key exchange (X25519), so
the system stays safe even if one of the two turns out to be weaker
than expected. It does not invent its own post-quantum algorithm.
See [pqc-status.md](pqc-status.md) for exactly what is real and how
the binding was verified.

## Where does BB84 / quantum key distribution fit?

BB84 is a different idea: instead of maths, it uses physics. Alice
sends Bob single photons, each carrying a bit in one of two bases.
If Eve tries to read them, quantum mechanics says she disturbs them —
and Alice and Bob can detect that disturbance as errors (the QBER,
quantum bit error rate) and throw the key away.

That is real, and it is what the demo in this repository simulates.
But it is not a magic replacement for everything:

- It needs special hardware (photon sources, detectors) and, usually,
  a dedicated fibre link. It does not work over the ordinary internet.
- Key rates are low and distances are limited.
- It solves key *agreement*, not authentication: Alice and Bob still
  need to be sure they are talking to each other, which needs
  classical (or post-quantum) signatures.
- A simulation, like the one in this repository, is a teaching model.
  It shows the logic of BB84; it is not a quantum channel.

For most applications, post-quantum KEMs (ML-KEM) are the practical
answer. QKD is for specific, high-assurance links where its cost and
limits are acceptable.

## Honest limits

- No algorithm is proven unbreakable. "Post-quantum" means "we have
  no known quantum attack", not "no attack exists".
- New algorithms have less history than RSA, which has been attacked
  for decades. That is exactly why hybrid mode and audits matter.
- Cryptography is only one part of security. Stolen passwords, buggy
  software, and misconfigured servers break systems far more often
  than broken ciphers do.
- This repository is a prototype. Its BB84 exchange is simulated, and
  it has not been audited. The post-quantum key exchange is real
  (ML-KEM via liboqs, verified against liboqs's published KATs), but
  the code around it is unaudited. Do not use it to protect real secrets.

## If you remember one thing

> The lock on the message (AES-256) is fine. The handshake that agrees
> the key (RSA/ECC) is the part that needs replacing — with
> standardised post-quantum KEMs, in hybrid mode, and with an audit
> before anyone trusts it with real data.
