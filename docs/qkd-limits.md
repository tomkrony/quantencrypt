# QKD limits — an honest account

Quantum key distribution (QKD) is real physics, and it is also
easy to oversell. This document states what QKD can and cannot
do, what the simulation in this repository is and is not, and
when post-quantum cryptography (PQC) is the better answer.

> **Prototype disclaimer:** the QKD in this repository is a
> simulation with classical randomness. Nothing here talks to
> real quantum hardware. Do not use it to protect real secrets.

## What the simulation is

`src/quantencrypt/qkd.py` runs BB84 over a *channel adapter*:
`SimulatedChannel` (ideal, noisy, and/or eavesdropped) and
`CloudSimulatorChannel` (a stub with the same API — it simulates
locally and makes no network calls). The same application code
runs against any adapter, which is the point of the interface:
when a real simulator or device backend exists, it plugs in
behind `QuantumChannel` without changing the demo.

The simulation adds the two steps a real QKD system needs after
sifting: **error correction** (educational Cascade-style
block-parity reconciliation in `reconcile()`) and **privacy
amplification** (HKDF-SHA256 in `privacy_amplify()`). Both are
labelled educational. A production system would use a vetted
error-correction code (e.g. LDPC) with a published security
analysis, and a privacy-amplification proof that accounts for
every leaked bit.

## Threat model — what Eve can and cannot do

| Mode | What Eve can do | What is detected | What is not protected |
|---|---|---|---|
| Ideal simulated channel | Nothing (no Eve, no noise) | — | Nothing is at stake: this is a simulation |
| Noisy simulated channel | Nothing beyond the modelled noise | QBER rises with noise; above 11% the run aborts | Noise is random, not adversarial |
| Eavesdropper on | Intercept-resend every qubit | QBER jumps to ~25%; the run aborts | A smarter Eve (e.g. photon-number-splitting, side channels) is **not** modelled |
| Cloud-simulator stub | Nothing — it is a local simulation | Same as the simulated channel | It is not a real simulator or device |
| Real QKD device (not in this repo) | Depends on the device: detector blinding, Trojan-horse, and other implementation attacks are real research topics | QBER, plus device-specific monitoring | QKD secures the *key exchange*, not the endpoints, the software, or the classical channel's authentication |

Three things QKD never does, in any mode:

1. **It does not authenticate the classical channel.** BB84
   needs an authenticated public channel for basis comparison
   and reconciliation, or Eve can impersonate Bob. In this
   prototype that channel is the function call itself.
2. **It does not protect the endpoints.** If Alice's or Bob's
   computer is compromised, the key is compromised, QKD or not.
3. **It does not make the key unbreakable in an absolute sense.**
   Its security rests on physics *and* on the implementation
   being correct. Implementation attacks against real QKD
   devices are a published field of research.

## Distance

Real QKD over optical fibre loses photons with distance. As a
rough guide for current commercial systems:

- **Metropolitan fibre, up to ~50–100 km:** the practical
  range for most deployed QKD links. Key rates are usable.
- **~100–300 km:** possible with trusted nodes or
  measurement-device-independent QKD, at much lower key rates
  and higher cost. "Trusted node" means the node sees the key
  in the clear — it must be trusted, which is a security
  assumption, not a detail.
- **Intercontinental:** satellite QKD (e.g. Micius-class
  experiments) has demonstrated it, but it is research-grade
  infrastructure, not a product you buy off the shelf.

The simulation has no distance at all: bits are drawn from a
random generator. Do not quote simulation key rates as if they
were measured over fibre.

## Key rate

Key rate is measured in final key bits per sent qubit
(`QKDResult.key_rate`), and in practice in bits per second,
which depends on the source repetition rate. In this
simulation, with 1,024 sent qubits and no noise, the sift
rate is ~50% and the final 256-bit key gives a key rate of
0.25 bits/qubit — before accounting for the time a real
source, detector, and classical post-processing would take.

Real systems report key rates from bits per second (long,
noisy links) to megabits per second (short, clean links).
Key rate falls steeply with distance and noise, and the
reconciliation + privacy-amplification steps in this module
shrink the key further: every parity bit exchanged during
reconciliation is subtracted, plus a safety margin. That
shrinkage is the honest price of error correction, and it is
why the module counts leaked parity bits instead of hiding
them.

## Cost

Real QKD is expensive: dedicated fibre or free-space links,
single-photon sources and detectors (often cooled), and
specialist installation and maintenance. A realistic
deployment is a capital project, not a software licence.
That cost is the main reason QKD is a niche answer, and it
belongs in any honest comparison with PQC, which runs on
ordinary servers.

## When QKD is — and is not — the right answer

**QKD may be worth considering when:**

- Two fixed sites need long-term secrecy (decades) and the
  threat model includes a future quantum computer *and*
  "harvest now, decrypt later" attacks on today's traffic.
- A dedicated fibre link already exists between the sites,
  and the budget covers specialist hardware.
- The organisation can staff and audit a physical deployment.

**Post-quantum cryptography is almost always the better answer when:**

- The endpoints are ordinary servers, laptops, or phones.
- The data travels over the public internet.
- The budget is a software budget, not a hardware project.
- The goal is to protect *many* connections, not one fixed
  link — PQC (ML-KEM + X25519, as in Phase 2 of this project)
  scales the way software scales.

**The default recommendation of this project is PQC.** QKD
is kept here as a simulation and education module, and as an
adapter interface for the day a real backend exists. The
real key exchange in this repository is the Phase 2 hybrid
KEM, not BB84.

## What would change this assessment

- A real QKD simulator or device backend behind the
  `QuantumChannel` interface, with measured (not simulated)
  QBER, key rate, and distance.
- A published threat model for that backend, including its
  implementation attacks and mitigations.
- An independent audit of the reconciliation and privacy
  amplification code.

Until then, treat everything in `qkd.py` as a teaching model
with a real interface — useful for learning and for building
the plumbing, not as evidence about real quantum hardware.
