"""Smoke tests for the static interactive web demo (demo/index.html).

These check the demo is self-contained and has the required pieces;
the browser behaviour itself is verified by serving it and checking
the JavaScript parses (see the manual smoke check in the report).
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo" / "index.html"


def test_demo_exists_and_is_self_contained():
    html = DEMO.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    # No external scripts, stylesheets, or CDN dependencies.
    assert not re.search(r'<script[^>]+src="https?://', html)
    assert not re.search(r'<link[^>]+href="https?://', html)
    assert "cdn" not in html.lower()


def test_demo_has_required_features():
    html = DEMO.read_text(encoding="utf-8")
    for needle in (
        "Prototype disclaimer",
        "Eve is listening",
        "QBER",
        "sifted",
        "AES-GCM",
        "crypto.subtle",
        "simulateBB84",
        "Run one exchange",
        "Encrypt &amp; decrypt",
        "11%",
    ):
        assert needle in html, f"demo is missing: {needle}"


def test_demo_docs_exist():
    assert (ROOT / "docs" / "explainer.md").exists()
    assert (ROOT / "docs" / "walkthrough.md").exists()
    assert (ROOT / "examples" / "encrypt_file.py").exists()
    assert (ROOT / "examples" / "encrypt_message.py").exists()
