"""Tests for the example integrations in examples/.

The example scripts are plain scripts, not installed packages, so
they are loaded from their file paths with importlib.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def _load(name: str):
    path = EXAMPLES / name
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


encrypt_file = _load("encrypt_file.py")
encrypt_message = _load("encrypt_message.py")


def test_encrypt_file_round_trip_bb84(tmp_path):
    src = tmp_path / "notes.txt"
    src.write_bytes(b"Top secret demo notes.\nSecond line.\n")
    out = tmp_path / "notes.txt.qe"
    restored = tmp_path / "notes-restored.txt"
    assert encrypt_file.main(
        ["encrypt", str(src), str(out), "--seed", "42"]) == 0
    assert out.exists() and out.stat().st_size > len(b"Top secret demo notes.\nSecond line.\n")
    assert encrypt_file.main(
        ["decrypt", str(out), str(restored), "--seed", "42"]) == 0
    assert restored.read_bytes() == src.read_bytes()


def test_encrypt_file_round_trip_key_file(tmp_path):
    src = tmp_path / "data.bin"
    src.write_bytes(bytes(range(256)))
    key_file = tmp_path / "my.key"
    out = tmp_path / "data.qe"
    restored = tmp_path / "data-restored.bin"
    assert encrypt_file.main(
        ["encrypt", str(src), str(out), "--key-file", str(key_file)]) == 0
    assert key_file.exists() and len(key_file.read_bytes()) == 32
    assert encrypt_file.main(
        ["decrypt", str(out), str(restored), "--key-file", str(key_file)]) == 0
    assert restored.read_bytes() == src.read_bytes()


def test_encrypt_file_tampered_or_wrong_key_fails(tmp_path):
    src = tmp_path / "a.txt"
    src.write_bytes(b"hello")
    out = tmp_path / "a.qe"
    assert encrypt_file.main(
        ["encrypt", str(src), str(out), "--seed", "7"]) == 0
    # Wrong seed -> wrong key -> authentication failure.
    assert encrypt_file.main(
        ["decrypt", str(out), str(tmp_path / "b.txt"), "--seed", "8"]) == 1
    # Tampered ciphertext -> authentication failure.
    data = bytearray(out.read_bytes())
    data[-1] ^= 0xFF
    out.write_bytes(bytes(data))
    assert encrypt_file.main(
        ["decrypt", str(out), str(tmp_path / "c.txt"), "--seed", "7"]) == 1


def test_encrypt_message_round_trip():
    from quantencrypt.hybrid import generate_key

    key = generate_key()
    envelope = encrypt_message.encrypt_message(key, "alice", "Meet at 18:00")
    parsed = json.loads(envelope)
    assert parsed["sender"] == "alice"
    assert parsed["ciphertext_b64"]
    sender, plaintext = encrypt_message.decrypt_message(key, envelope)
    assert (sender, plaintext) == ("alice", "Meet at 18:00")


def test_encrypt_message_wrong_key_fails():
    from quantencrypt.hybrid import generate_key

    envelope = encrypt_message.encrypt_message(generate_key(), "bob", "hi")
    with pytest.raises(Exception):
        encrypt_message.decrypt_message(generate_key(), envelope)


def test_encrypt_message_cli_send_receive(tmp_path, capsys):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    send = subprocess.run(
        [sys.executable, str(EXAMPLES / "encrypt_message.py"),
         "send", "--from", "alice", "--seed", "42", "Hello, Bob!"],
        capture_output=True, text=True, env=env,
        cwd=ROOT, check=False,
    )
    assert send.returncode == 0, send.stderr
    envelope = send.stdout.strip()
    receive = subprocess.run(
        [sys.executable, str(EXAMPLES / "encrypt_message.py"),
         "receive", "--seed", "42", envelope],
        capture_output=True, text=True, env=env,
        cwd=ROOT, check=False,
    )
    assert receive.returncode == 0, receive.stderr
    assert receive.stdout.strip() == "alice: Hello, Bob!"
