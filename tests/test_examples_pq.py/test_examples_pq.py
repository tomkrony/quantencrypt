"""Tests for the post-quantum file-encryption example."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from quantencrypt.pq import backend_available

needs_pq = pytest.mark.skipif(
    not backend_available(), reason="liboqs not installed"
)

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "encrypt_file_pq.py"


def _run(*args: str, expect: int = 0) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [sys.executable, str(EXAMPLE), *args],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == expect, result.stderr
    return result


@needs_pq
def test_example_end_to_end(tmp_path):
    keys = tmp_path / "keys"
    plaintext = tmp_path / "notes.txt"
    encrypted = tmp_path / "notes.txt.qe"
    restored = tmp_path / "notes-restored.txt"
    plaintext.write_text("secret plans for a quantum-safe future")
    _run("genkeys", str(keys), "alice")
    _run("encrypt", str(keys), "alice", str(plaintext), str(encrypted))
    envelope = json.loads(encrypted.read_text())
    assert envelope["mode"] == "hybrid-mlkem768-x25519"
    assert envelope["kem_algorithm"] == "ML-KEM-768"
    _run("decrypt", str(keys), "alice", str(encrypted), str(restored))
    assert restored.read_text() == "secret plans for a quantum-safe future"


@needs_pq
def test_example_rotation_keeps_old_files_readable(tmp_path):
    keys = tmp_path / "keys"
    plaintext = tmp_path / "notes.txt"
    encrypted = tmp_path / "notes.txt.qe"
    restored = tmp_path / "notes-restored.txt"
    plaintext.write_text("before rotation")
    _run("genkeys", str(keys), "alice")
    _run("encrypt", str(keys), "alice", str(plaintext), str(encrypted))
    _run("rotate", str(keys), "alice")
    _run("decrypt", str(keys), "alice", str(encrypted), str(restored))
    assert restored.read_text() == "before rotation"


def test_example_classical_only_genkeys(tmp_path):
    keys = tmp_path / "keys"
    _run("genkeys", "--classical-only", str(keys), "bob")
    assert (keys / "bob.meta.json").exists()
    meta = json.loads((keys / "bob.meta.json").read_text())
    assert meta["mode"] == "classical-only-x25519"
