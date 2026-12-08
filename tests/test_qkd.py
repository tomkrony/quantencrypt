"""Tests for the QKD adapter interface, reconciliation and privacy amplification."""

import pytest

from quantencrypt.qkd import (
    CloudSimulatorChannel,
    QKDAbortError,
    SimulatedChannel,
    estimate_key_rate,
    privacy_amplify,
    reconcile,
    reconcile_and_amplify,
    run_qkd,
)


def _noisy_bits(bits, error_positions):
    out = list(bits)
    for i in error_positions:
        out[i] ^= 1
    return out


# -- channels ---------------------------------------------------------


def test_clean_channel_qber_near_zero():
    # n=1024: ~512 sifted bits leave enough material for a 256-bit
    # final key after the parity bits leaked in reconciliation and
    # the safety margin are subtracted.
    result = run_qkd(SimulatedChannel(), n=1024, seed=42)
    assert not result.aborted
    assert result.final_key is not None
    assert result.qber < 0.02
    assert result.sifted_length > 400
    assert 0.4 < result.sift_rate < 0.6
    assert result.final_key_bits == 256


def test_same_seed_same_run():
    a = run_qkd(SimulatedChannel(), n=256, seed=7)
    b = run_qkd(SimulatedChannel(), n=256, seed=7)
    assert a.final_key == b.final_key
    assert a.qber == b.qber


def test_noisy_channel_low_noise_reconciles():
    # 2% channel noise: QBER stays well under the abort threshold,
    # reconciliation fixes the errors, and the final key is usable.
    result = run_qkd(SimulatedChannel(noise_rate=0.02), n=1024, seed=3)
    assert not result.aborted
    assert result.final_key is not None
    assert result.qber < 0.11
    assert result.bits_corrected > 0
    assert result.residual_errors == 0


def test_noisy_channel_high_noise_aborts():
    result = run_qkd(SimulatedChannel(noise_rate=0.20), n=512, seed=3)
    assert result.aborted
    assert result.final_key is None
    assert result.qber > 0.11
    assert result.abort_reason


def test_eavesdropper_detected_and_aborted():
    result = run_qkd(SimulatedChannel(eavesdropper=True), n=512, seed=42)
    assert result.aborted
    assert result.final_key is None
    # Intercept-resend pushes QBER towards 25%.
    assert result.qber > 0.15


def test_eve_detection_thresholds():
    # Over several seeds, Eve is caught every time; clean runs pass.
    for seed in range(5):
        assert run_qkd(SimulatedChannel(eavesdropper=True), n=1024, seed=seed).aborted
        assert not run_qkd(SimulatedChannel(), n=1024, seed=seed).aborted


def test_cloud_simulator_channel_same_api():
    channel = CloudSimulatorChannel(noise_rate=0.02)
    assert channel.backend == "cloud-simulator-stub"
    assert channel.simulator_url is None
    channel.configure("https://simulator.example.invalid/qkd")
    assert channel.simulator_url == "https://simulator.example.invalid/qkd"
    # Same API, same behaviour as the simulated channel for the same seed.
    a = run_qkd(channel, n=512, seed=11)
    b = run_qkd(SimulatedChannel(noise_rate=0.02), n=512, seed=11)
    assert a.final_key == b.final_key
    assert a.qber == b.qber


def test_cloud_simulator_connect_not_implemented():
    with pytest.raises(NotImplementedError):
        CloudSimulatorChannel().connect()


# -- key rate ----------------------------------------------------------


def test_key_rate_measurement():
    result = run_qkd(SimulatedChannel(), n=1024, seed=1)
    rates = estimate_key_rate(
        result.bits_sent, result.sifted_length, result.final_key_bits
    )
    assert rates["sift_rate"] == pytest.approx(result.sift_rate)
    assert rates["key_rate"] == pytest.approx(256 / 1024)
    assert 0.0 < rates["retention"] <= 1.0
    assert result.key_rate == pytest.approx(256 / 1024)


def test_key_rate_aborted_run_is_zero():
    result = run_qkd(SimulatedChannel(eavesdropper=True), n=256, seed=1)
    assert result.key_rate == 0.0
    assert estimate_key_rate(256, result.sifted_length, 0)["key_rate"] == 0.0


# -- reconciliation ------------------------------------------------------


def test_reconcile_fixes_low_error_rate():
    alice = [i % 2 for i in range(512)]
    bob = _noisy_bits(alice, [3, 100, 250, 400])
    rec = reconcile(alice, bob, seed=5)
    assert rec.corrected_bits == alice
    assert rec.bits_corrected == 4
    assert rec.residual_errors == 0
    assert rec.parity_bits_leaked > 0


def test_reconcile_high_error_rate_leaves_residuals():
    alice = [i % 2 for i in range(256)]
    bob = _noisy_bits(alice, list(range(0, 256, 4)))  # 25% errors
    rec = reconcile(alice, bob, seed=5)
    assert rec.residual_errors > 0


def test_reconcile_rejects_mismatched_lengths():
    with pytest.raises(ValueError):
        reconcile([0, 1], [0])


def test_reconcile_and_amplify_aborts_on_high_qber():
    alice = [0] * 512
    bob = _noisy_bits(alice, list(range(0, 512, 4)))
    with pytest.raises(QKDAbortError):
        reconcile_and_amplify(alice, bob)


def test_reconcile_and_amplify_success():
    alice = [(i * 7) % 2 for i in range(1024)]
    bob = _noisy_bits(alice, [10, 200, 500])
    key, rec, qber = reconcile_and_amplify(alice, bob, seed=9)
    assert len(key) == 32
    assert rec.residual_errors == 0
    assert qber < 0.11


# -- privacy amplification ------------------------------------------------


def test_privacy_amplify_deterministic_and_sized():
    bits = [(i * 3) % 2 for i in range(512)]
    key1 = privacy_amplify(bits, output_bits=256)
    key2 = privacy_amplify(bits, output_bits=256)
    assert key1 == key2
    assert len(key1) == 32
    assert len(privacy_amplify(bits, output_bits=128)) == 16


def test_privacy_amplify_one_bit_change_changes_key():
    bits = [0] * 512
    flipped = list(bits)
    flipped[100] ^= 1
    assert privacy_amplify(bits) != privacy_amplify(flipped)


def test_privacy_amplify_rejects_too_long_output():
    with pytest.raises(ValueError):
        privacy_amplify([0] * 64, output_bits=128)
