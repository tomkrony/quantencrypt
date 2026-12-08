"""QKD adapter interface — BB84 over pluggable channels.

This module defines one common API for quantum key distribution
runs, so the same application code can run against different
channels:

- :class:`SimulatedChannel` — the channel used by the BB84
  simulation: classical random draws stand in for qubits, with
  optional channel noise and an optional eavesdropper.
- :class:`CloudSimulatorChannel` — a stub with the same API, for a
  cloud QKD simulator. It currently simulates locally and makes
  **no network calls**; a real integration would implement
  :meth:`CloudSimulatorChannel.connect` against a simulator
  endpoint. It is here so the adapter interface is exercised
  end-to-end before any real backend exists.
- A hardware QKD device would be a third adapter implementing the
  same :class:`QuantumChannel` interface. There is no hardware
  adapter in this repository.

The module also adds the two steps the Phase 0/1 simulation was
missing, which a real QKD system needs before a sifted key can be
used:

- **Error correction** (:func:`reconcile`): an educational
  Cascade-style block-parity reconciliation. Alice and Bob compare
  parities of blocks of the sifted key (in a real system those
  parities travel over the public authenticated channel, and the
  number of parity bits leaked is counted here), bisect blocks
  whose parity disagrees to find and flip the wrong bit, and
  repeat with new shuffles. It is labelled educational: a
  production system would use a vetted error-correction code
  (e.g. LDPC) with a published security analysis.
- **Privacy amplification** (:func:`privacy_amplify`): the
  reconciled key is hashed with HKDF-SHA256 into a shorter final
  key, so the information Eve could have gained — from the parity
  bits exchanged during reconciliation, and from any qubits she
  intercepted — is (up to the chosen safety margin) squeezed out.
  :func:`reconcile_and_amplify` ties the two together and aborts
  when the QBER is too high to trust the key at all.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used
to protect real secrets. The "quantum channel" here is simulated
with classical randomness; nothing in this module talks to real
quantum hardware.
"""

from __future__ import annotations

import hashlib
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Abort a QKD run when the quantum bit error rate exceeds this.
#: BB84 with an intercept-resend eavesdropper gives ~25% QBER, so
#: 11% leaves a wide margin while tolerating realistic channel
#: noise. This is the same threshold the demos already used.
QBER_ABORT_THRESHOLD = 0.11

#: Bits of safety margin subtracted from the reconciled key before
#: privacy amplification, on top of the parity bits leaked during
#: reconciliation. Educational, not a security proof.
PRIVACY_AMPLIFICATION_MARGIN_BITS = 32

#: HKDF info string binding privacy-amplified keys to this
#: construction. Changing the construction means changing this.
PA_HKDF_INFO = b"quantencrypt-qkd-pa-v1"


class QKDAbortError(ValueError):
    """Raised when a QKD run must not produce a key.

    Either the QBER is too high (an eavesdropper may be present, or
    the channel is too noisy), reconciliation did not converge, or
    there is not enough reconciled key material left after
    accounting for the parity bits leaked during reconciliation.
    """


# ------------------------------------------------------------------
# Channels
# ------------------------------------------------------------------


class QuantumChannel(ABC):
    """Interface for a quantum channel.

    A channel takes Alice's qubits — here, her bits and the bases
    she encoded them in — and returns what Bob receives: the bits
    and bases as they arrive at his end, after any noise or
    eavesdropping the channel models. Bob then measures in his own
    bases (see :func:`run_qkd`); the channel itself does not do
    Bob's measurement.

    Every adapter must set :attr:`name`, :attr:`backend` and
    :attr:`description`, and must be honest about what it is:
    a simulation is a simulation.
    """

    name: str = "channel"
    backend: str = "unknown"
    description: str = ""

    @abstractmethod
    def transmit(
        self,
        alice_bits: list[int],
        alice_bases: list[int],
        rng: random.Random,
    ) -> tuple[list[int], list[int]]:
        """Transmit Alice's qubits to Bob.

        Args:
            alice_bits: The bit (0/1) Alice encoded in each qubit.
            alice_bases: The basis (0 = rectilinear, 1 = diagonal)
                Alice used for each qubit.
            rng: The run's random generator, for reproducibility.

        Returns:
            ``(received_bits, received_bases)`` — the bits and
            bases as they arrive at Bob. Lengths match the inputs.
        """


class SimulatedChannel(QuantumChannel):
    """A simulated quantum channel.

    With ``noise_rate=0`` and ``eavesdropper=False`` this is an
    ideal channel: Bob receives exactly what Alice sent. With
    ``noise_rate > 0`` each received bit flips independently with
    that probability (channel noise — a dark count / misalignment
    model, in miniature). With ``eavesdropper=True`` Eve intercepts
    every qubit, measures it in a random basis, and re-sends a
    qubit in her basis — the intercept-resend attack from
    :mod:`quantencrypt.bb84`, which pushes the QBER towards 25%.

    This is a simulation with classical randomness, not a real
    quantum channel.
    """

    def __init__(
        self,
        noise_rate: float = 0.0,
        eavesdropper: bool = False,
    ) -> None:
        if not 0.0 <= noise_rate <= 1.0:
            raise ValueError("noise_rate must be between 0 and 1")
        self.noise_rate = noise_rate
        self.eavesdropper = eavesdropper
        self.name = "simulated"
        self.backend = "simulation"
        self.description = (
            "Simulated quantum channel (classical randomness; "
            f"noise_rate={noise_rate}, "
            f"eavesdropper={'yes' if eavesdropper else 'no'})"
        )

    def transmit(
        self,
        alice_bits: list[int],
        alice_bases: list[int],
        rng: random.Random,
    ) -> tuple[list[int], list[int]]:
        received_bits = list(alice_bits)
        received_bases = list(alice_bases)

        if self.eavesdropper:
            for i in range(len(alice_bits)):
                eve_basis = rng.randint(0, 1)
                if eve_basis == alice_bases[i]:
                    eve_bit = alice_bits[i]
                else:
                    eve_bit = rng.randint(0, 1)
                received_bits[i] = eve_bit
                received_bases[i] = eve_basis

        if self.noise_rate > 0.0:
            for i in range(len(received_bits)):
                if rng.random() < self.noise_rate:
                    received_bits[i] ^= 1

        return received_bits, received_bases


class CloudSimulatorChannel(SimulatedChannel):
    """Stub adapter for a cloud QKD simulator — same API, no calls.

    This adapter exists so application code can be written against
    the :class:`QuantumChannel` interface and exercised end-to-end
    before any real backend exists. Today it behaves exactly like
    :class:`SimulatedChannel`: it simulates locally and makes **no
    network calls**. :meth:`configure` records a simulator URL for
    a future integration; :meth:`connect` raises
    :class:`NotImplementedError` until a real simulator endpoint
    is implemented, and it is never called by :func:`run_qkd`.

    Do not present results from this channel as results from a
    real QKD device or a real cloud simulator.
    """

    def __init__(
        self,
        noise_rate: float = 0.0,
        eavesdropper: bool = False,
        simulator_url: str | None = None,
    ) -> None:
        super().__init__(noise_rate=noise_rate, eavesdropper=eavesdropper)
        self.simulator_url = simulator_url
        self.name = "cloud-simulator"
        self.backend = "cloud-simulator-stub"
        self.description = (
            "Cloud QKD simulator (STUB — simulates locally, "
            "no network calls; configure a simulator_url for a "
            "future real integration)"
        )

    def configure(self, simulator_url: str) -> None:
        """Record a simulator endpoint URL for a future integration.

        This only stores the URL. It does not connect, and it does
        not change how :meth:`transmit` behaves.
        """
        self.simulator_url = simulator_url

    def connect(self) -> None:
        """Connect to the cloud simulator.

        Not implemented: there is no simulator endpoint in this
        prototype. Raises :class:`NotImplementedError`.
        """
        raise NotImplementedError(
            "CloudSimulatorChannel is a stub: no simulator endpoint "
            "is implemented, and no network calls are made. "
            "Configure a real endpoint and implement connect() "
            "before using this channel as anything but a local "
            "simulation."
        )


# ------------------------------------------------------------------
# Results
# ------------------------------------------------------------------


@dataclass
class QKDResult:
    """Result of one QKD key-exchange run over a channel."""

    channel_name: str
    channel_backend: str
    bits_sent: int
    sifted_length: int
    qber: float
    eavesdropper: bool
    noise_rate: float
    aborted: bool
    abort_reason: str | None = None
    final_key: bytes | None = None
    bits_corrected: int = 0
    parity_bits_leaked: int = 0
    residual_errors: int = 0

    @property
    def sift_rate(self) -> float:
        """Fraction of sent qubits that survived sifting."""
        return self.sifted_length / self.bits_sent if self.bits_sent else 0.0

    @property
    def key_rate(self) -> float:
        """Final key bits per sent qubit (0 when aborted)."""
        if self.final_key is None or not self.bits_sent:
            return 0.0
        return (len(self.final_key) * 8) / self.bits_sent

    @property
    def final_key_bits(self) -> int:
        return len(self.final_key) * 8 if self.final_key is not None else 0


@dataclass
class ReconciliationResult:
    """Outcome of one error-correction run."""

    corrected_bits: list[int]
    bits_corrected: int
    parity_bits_leaked: int
    residual_errors: int
    rounds: int


# ------------------------------------------------------------------
# Error correction (educational Cascade-style reconciliation)
# ------------------------------------------------------------------


def _parity(bits: list[int]) -> int:
    return sum(bits) % 2


def _bisect_correct(
    alice_bits: list[int],
    bob_bits: list[int],
    indices: list[int],
    corrected: list[int],
    leaked: list[int],
) -> None:
    """Find and flip one differing bit inside ``indices``.

    Recursively bisects the block, comparing parities, until a
    single position is left, then flips Bob's bit there. Each
    parity comparison leaks one bit (counted in ``leaked``).
    ``corrected`` counts the flipped bits (always 0 or 1 here).
    """
    if len(indices) == 1:
        bob_bits[indices[0]] ^= 1
        corrected[0] += 1
        return
    half = len(indices) // 2
    first, second = indices[:half], indices[half:]
    leaked[0] += 1
    if _parity([alice_bits[i] for i in first]) != _parity(
        [bob_bits[i] for i in first]
    ):
        _bisect_correct(alice_bits, bob_bits, first, corrected, leaked)
    else:
        _bisect_correct(alice_bits, bob_bits, second, corrected, leaked)


def reconcile(
    alice_bits: list[int],
    bob_bits: list[int],
    seed: int | None = None,
    block_size: int = 8,
    rounds: int = 4,
) -> ReconciliationResult:
    """Reconcile Bob's sifted key with Alice's.

    Cascade-style, educational: in each round the key is shuffled
    (seeded, so runs are reproducible), split into blocks whose
    size doubles each round, and the parity of each block is
    compared. A block whose parity disagrees is bisected to find
    and flip one wrong bit. Blocks whose parity agrees are left
    alone — an even number of errors in one block can hide from a
    single parity check, which is why several rounds with
    different shuffles are needed.

    In a real system the parities are exchanged over the public
    authenticated channel, so each comparison leaks one bit of
    information about the key to anyone listening — including Eve.
    :func:`privacy_amplify` exists to remove exactly that
    leakage (plus a safety margin). The count is returned in
    ``parity_bits_leaked``; do not ignore it.

    Args:
        alice_bits: Alice's sifted key bits (the reference).
        bob_bits: Bob's sifted key bits (to be corrected).
        seed: Seed for the shuffles; same seed, same result.
        block_size: Starting block size in round 0; it doubles
            each round.
        rounds: Number of shuffle-and-correct rounds.

    Returns:
        A :class:`ReconciliationResult` with Bob's corrected bits,
        how many bits were flipped, how many parity bits were
        leaked, and how many errors remain (0 means the keys now
        agree — check this before using the key).
    """
    if len(alice_bits) != len(bob_bits):
        raise ValueError("alice_bits and bob_bits must have the same length")
    if block_size < 2:
        raise ValueError("block_size must be at least 2")
    n = len(alice_bits)
    bob = list(bob_bits)
    corrected = [0]
    leaked = [0]
    rng = random.Random(seed)

    for round_no in range(rounds):
        order = list(range(n))
        rng.shuffle(order)
        size = block_size * (2**round_no)
        for start in range(0, n, size):
            block = order[start : start + size]
            if len(block) < 2:
                continue
            leaked[0] += 1
            if _parity([alice_bits[i] for i in block]) != _parity(
                [bob[i] for i in block]
            ):
                _bisect_correct(alice_bits, bob, block, corrected, leaked)

    residual = sum(1 for a, b in zip(alice_bits, bob) if a != b)
    return ReconciliationResult(
        corrected_bits=bob,
        bits_corrected=corrected[0],
        parity_bits_leaked=leaked[0],
        residual_errors=residual,
        rounds=rounds,
    )


# ------------------------------------------------------------------
# Privacy amplification
# ------------------------------------------------------------------


def privacy_amplify(
    reconciled_bits: list[int],
    output_bits: int = 256,
    context: bytes = PA_HKDF_INFO,
    salt: bytes | None = None,
) -> bytes:
    """Compress a reconciled key into a shorter final key.

    HKDF-SHA256 over the reconciled bits (as an ASCII "0101…"
    string — the same encoding :func:`quantencrypt.hybrid.derive_key`
    uses). Shortening the key is the point: Eve may know some of
    the reconciled bits (from the parity bits leaked during
    reconciliation, and from any qubits she intercepted), and
    hashing the whole key down to fewer bits makes her partial
    knowledge (almost) useless.

    Args:
        reconciled_bits: The error-corrected sifted key bits.
        output_bits: Length of the final key, in bits. Must be a
            multiple of 8 and no longer than the input.
        context: HKDF info string; changing it gives an unrelated
            key from the same input.
        salt: Optional HKDF salt (``None`` means a zero salt).

    Returns:
        ``output_bits // 8`` bytes.
    """
    if output_bits <= 0 or output_bits % 8 != 0:
        raise ValueError("output_bits must be a positive multiple of 8")
    if output_bits > len(reconciled_bits):
        raise ValueError(
            "output_bits cannot exceed the reconciled key length "
            f"({len(reconciled_bits)} bits)"
        )
    data = "".join(str(b) for b in reconciled_bits).encode("ascii")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=output_bits // 8,
        salt=salt,
        info=context,
    ).derive(data)


def reconcile_and_amplify(
    alice_bits: list[int],
    bob_bits: list[int],
    qber_threshold: float = QBER_ABORT_THRESHOLD,
    output_bits: int = 256,
    seed: int | None = None,
) -> tuple[bytes, ReconciliationResult, float]:
    """Reconcile a sifted key pair and amplify it into a final key.

    Aborts — raises :class:`QKDAbortError` — when the QBER is
    above ``qber_threshold`` (the key cannot be trusted), when
    reconciliation leaves residual errors, or when not enough key
    material remains after subtracting the leaked parity bits and
    the safety margin. Never returns a key in those cases.

    Returns:
        ``(final_key, reconciliation, qber)``.
    """
    if len(alice_bits) != len(bob_bits):
        raise ValueError("alice_bits and bob_bits must have the same length")
    if not alice_bits:
        raise QKDAbortError("empty sifted key — nothing to reconcile")
    errors = sum(1 for a, b in zip(alice_bits, bob_bits) if a != b)
    qber = errors / len(alice_bits)
    if qber > qber_threshold:
        raise QKDAbortError(
            f"QBER {qber:.3f} exceeds abort threshold "
            f"{qber_threshold:.3f} — an eavesdropper may be present "
            "or the channel is too noisy; this key must not be used"
        )
    rec = reconcile(alice_bits, bob_bits, seed=seed)
    if rec.residual_errors:
        raise QKDAbortError(
            f"reconciliation did not converge: "
            f"{rec.residual_errors} errors remain after "
            f"{rec.rounds} rounds; this key must not be used"
        )
    usable = len(alice_bits) - rec.parity_bits_leaked - PRIVACY_AMPLIFICATION_MARGIN_BITS
    if usable < output_bits:
        raise QKDAbortError(
            f"not enough key material: {len(alice_bits)} sifted bits "
            f"minus {rec.parity_bits_leaked} leaked parity bits and "
            f"{PRIVACY_AMPLIFICATION_MARGIN_BITS} safety margin "
            f"leaves {usable} bits, less than the requested "
            f"{output_bits}-bit final key"
        )
    return privacy_amplify(rec.corrected_bits, output_bits=output_bits), rec, qber


# ------------------------------------------------------------------
# Running a key exchange over a channel
# ------------------------------------------------------------------


def run_qkd(
    channel: QuantumChannel,
    n: int = 256,
    seed: int | None = None,
    qber_threshold: float = QBER_ABORT_THRESHOLD,
    output_bits: int = 256,
) -> QKDResult:
    """Run one BB84 key exchange over ``channel``.

    Alice picks random bits and bases, the channel transmits them,
    Bob picks random bases and measures (matching basis: he gets
    the received bit; otherwise a random bit), the bases are
    compared publicly and the matching positions are kept as the
    sifted key. The sifted key is then reconciled and privacy
    amplified — unless the QBER is too high, in which case the run
    aborts and ``final_key`` is ``None``.

    The same application code runs against any
    :class:`QuantumChannel` adapter: simulated, cloud-simulator
    stub, or (in future) hardware.

    Args:
        channel: The channel adapter to use.
        n: Number of qubits Alice sends.
        seed: Random seed for a reproducible run.
        qber_threshold: Abort when the QBER exceeds this.
        output_bits: Length of the final key, in bits.

    Returns:
        A :class:`QKDResult`. Check ``aborted`` / ``final_key``
        before using the key.
    """
    if n <= 0:
        raise ValueError("n must be positive")
    rng = random.Random(seed)

    alice_bits = [rng.randint(0, 1) for _ in range(n)]
    alice_bases = [rng.randint(0, 1) for _ in range(n)]
    bob_bases = [rng.randint(0, 1) for _ in range(n)]

    received_bits, received_bases = channel.transmit(
        alice_bits, alice_bases, rng
    )
    if len(received_bits) != n or len(received_bases) != n:
        raise ValueError("channel must return exactly n bits and n bases")

    bob_bits: list[int] = []
    for i in range(n):
        if bob_bases[i] == received_bases[i]:
            bob_bits.append(received_bits[i])
        else:
            bob_bits.append(rng.randint(0, 1))

    alice_sifted: list[int] = []
    bob_sifted: list[int] = []
    for i in range(n):
        if alice_bases[i] == bob_bases[i]:
            alice_sifted.append(alice_bits[i])
            bob_sifted.append(bob_bits[i])

    errors = sum(1 for a, b in zip(alice_sifted, bob_sifted) if a != b)
    qber = errors / len(alice_sifted) if alice_sifted else 0.0

    result = QKDResult(
        channel_name=channel.name,
        channel_backend=channel.backend,
        bits_sent=n,
        sifted_length=len(alice_sifted),
        qber=qber,
        eavesdropper=getattr(channel, "eavesdropper", False),
        noise_rate=getattr(channel, "noise_rate", 0.0),
        aborted=False,
    )

    try:
        final_key, rec, _ = reconcile_and_amplify(
            alice_sifted,
            bob_sifted,
            qber_threshold=qber_threshold,
            output_bits=output_bits,
            seed=seed,
        )
    except QKDAbortError as exc:
        result.aborted = True
        result.abort_reason = str(exc)
        return result

    result.final_key = final_key
    result.bits_corrected = rec.bits_corrected
    result.parity_bits_leaked = rec.parity_bits_leaked
    result.residual_errors = rec.residual_errors
    return result


def estimate_key_rate(
    bits_sent: int,
    sifted_length: int,
    final_key_bits: int,
) -> dict[str, float]:
    """Key-rate accounting for a QKD run, in bits per sent qubit.

    Returns sift rate, final-key rate, and the fraction of sifted
    bits that survived reconciliation and privacy amplification.
    """
    if bits_sent <= 0:
        raise ValueError("bits_sent must be positive")
    return {
        "sift_rate": sifted_length / bits_sent,
        "key_rate": final_key_bits / bits_sent,
        "retention": (
            final_key_bits / sifted_length if sifted_length else 0.0
        ),
    }


__all__ = [
    "PRIVACY_AMPLIFICATION_MARGIN_BITS",
    "QBER_ABORT_THRESHOLD",
    "PA_HKDF_INFO",
    "CloudSimulatorChannel",
    "QKDAbortError",
    "QKDResult",
    "QuantumChannel",
    "ReconciliationResult",
    "SimulatedChannel",
    "estimate_key_rate",
    "privacy_amplify",
    "reconcile",
    "reconcile_and_amplify",
    "run_qkd",
]
