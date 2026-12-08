"""BB84 quantum key distribution — simulation.

This is a *simulation* of the BB84 protocol, for teaching and for
prototyping the key-exchange interface. There is no real quantum
channel here: bits and bases are drawn from a (seedable) classical
random generator, and measurement outcomes are simulated.

Protocol, in brief:
- Alice picks a random bit (0/1) and a random basis (0 = rectilinear,
  1 = diagonal) for each position, and "sends" a qubit.
- Bob picks a random basis for each position and measures. When his
  basis matches Alice's, he recovers her bit; when it does not, his
  result is random (50/50).
- Alice and Bob publicly compare bases (not bits) and keep only the
  positions where the bases matched — the *sifted key*.
- If an eavesdropper (Eve) intercepts, she measures in a random basis
  and re-sends a qubit in the basis she measured. That disturbs the
  state, so about 25% of the sifted bits disagree — a high quantum bit
  error rate (QBER) reveals her presence.

Prototype disclaimer: this is a research / demo prototype, not
production-ready software. It is not audited and must not be used to
protect real secrets.
"""

from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass
class BB84Result:
    """Result of one simulated BB84 run."""

    bits_sent: int
    sifted_key: list[int]
    alice_sifted_bits: list[int]
    qber: float
    eavesdropper: bool
    seed: int | None

    @property
    def sifted_length(self) -> int:
        return len(self.sifted_key)

    def key_as_bytes(self) -> bytes:
        """Pack the sifted key bits into bytes (MSB first)."""
        bits = self.sifted_key
        out = bytearray()
        for i in range(0, len(bits) - len(bits) % 8, 8):
            byte = 0
            for bit in bits[i : i + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


def simulate_bb84(
    n: int = 256,
    seed: int | None = None,
    eavesdropper: bool = False,
) -> BB84Result:
    """Run one simulated BB84 key exchange.

    Args:
        n: Number of qubits Alice sends.
        seed: Seed for the random generator. The same seed always
            produces the same run, which makes demos and tests
            reproducible. ``None`` uses system randomness.
        eavesdropper: If True, Eve intercepts every qubit, measures it
            in a random basis, and re-sends a qubit in her basis.

    Returns:
        A :class:`BB84Result` with the sifted key and the QBER
        (fraction of sifted bits where Bob disagrees with Alice).
    """
    if n <= 0:
        raise ValueError("n must be positive")

    rng = random.Random(seed)

    alice_bits = [rng.randint(0, 1) for _ in range(n)]
    alice_bases = [rng.randint(0, 1) for _ in range(n)]
    bob_bases = [rng.randint(0, 1) for _ in range(n)]

    # What Bob actually receives, after any eavesdropping.
    received_bits = list(alice_bits)
    received_bases = list(alice_bases)

    if eavesdropper:
        for i in range(n):
            eve_basis = rng.randint(0, 1)
            # Eve measures: correct if her basis matches Alice's,
            # otherwise random.
            if eve_basis == alice_bases[i]:
                eve_bit = alice_bits[i]
            else:
                eve_bit = rng.randint(0, 1)
            # Eve re-sends a qubit in her basis with her measured bit.
            received_bits[i] = eve_bit
            received_bases[i] = eve_basis

    bob_bits: list[int] = []
    for i in range(n):
        if bob_bases[i] == received_bases[i]:
            bob_bits.append(received_bits[i])
        else:
            bob_bits.append(rng.randint(0, 1))

    # Sifting: keep only positions where Alice's and Bob's bases match.
    sifted_key: list[int] = []
    alice_sifted: list[int] = []
    for i in range(n):
        if alice_bases[i] == bob_bases[i]:
            sifted_key.append(bob_bits[i])
            alice_sifted.append(alice_bits[i])

    errors = sum(1 for a, b in zip(alice_sifted, sifted_key) if a != b)
    qber = errors / len(sifted_key) if sifted_key else 0.0

    return BB84Result(
        bits_sent=n,
        sifted_key=sifted_key,
        alice_sifted_bits=alice_sifted,
        qber=qber,
        eavesdropper=eavesdropper,
        seed=seed,
    )
