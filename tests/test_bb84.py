"""Tests for the BB84 simulation."""

from quantencrypt.bb84 import simulate_bb84


def test_seeded_run_is_reproducible():
    a = simulate_bb84(n=256, seed=42)
    b = simulate_bb84(n=256, seed=42)
    assert a.sifted_key == b.sifted_key
    assert a.qber == b.qber


def test_different_seeds_differ():
    a = simulate_bb84(n=256, seed=1)
    b = simulate_bb84(n=256, seed=2)
    assert a.sifted_key != b.sifted_key


def test_no_eavesdropper_has_zero_qber():
    # Without Eve, Bob recovers Alice's bit whenever the bases match.
    result = simulate_bb84(n=512, seed=7)
    assert result.qber == 0.0
    assert result.sifted_key == result.alice_sifted_bits


def test_sifted_key_is_about_half_the_bits():
    result = simulate_bb84(n=1000, seed=3)
    # Bases match ~50% of the time; allow a wide margin.
    assert 400 <= result.sifted_length <= 600


def test_eavesdropper_raises_qber():
    # With Eve intercepting every qubit, the sifted-key error rate
    # should be well above zero (theoretical ~25%).
    result = simulate_bb84(n=2000, seed=11, eavesdropper=True)
    assert result.qber > 0.10
    assert result.eavesdropper is True


def test_key_as_bytes_packs_bits():
    result = simulate_bb84(n=256, seed=42)
    raw = result.key_as_bytes()
    assert len(raw) == result.sifted_length // 8


def test_invalid_n_raises():
    import pytest

    with pytest.raises(ValueError):
        simulate_bb84(n=0)
