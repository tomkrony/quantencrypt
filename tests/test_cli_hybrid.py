"""Tests for the ``hybrid`` CLI demo command."""

import pytest

from quantencrypt.cli import main
from quantencrypt.pq import backend_available

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)


def test_hybrid_demo_runs_classical_only_without_flag(capsys):
    # Runs in both modes; without liboqs it says so explicitly.
    assert main(["hybrid", "--message", "cli test"]) == 0
    out = capsys.readouterr().out
    assert "decrypted message: 'cli test'" in out
    if backend_available():
        assert "mode: hybrid-mlkem768-x25519" in out
        assert "ML-DSA-65" in out
    else:
        assert "NOT AVAILABLE" in out
        assert "classical-only" in out


@needs_pq
def test_hybrid_demo_require_pq(capsys):
    assert main(["hybrid", "--require-pq"]) == 0
    out = capsys.readouterr().out
    assert "ML-KEM-768" in out
    assert "Hybrid demo complete." in out


def test_bb84_demo_still_works(capsys):
    assert main(["demo", "--bits", "256", "--seed", "42"]) == 0
    out = capsys.readouterr().out
    assert "decrypted message: 'Hello, quantum-safe world!'" in out
