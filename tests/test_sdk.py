"""Tests for the SDK client, against a real local server.

The SDK is a synchronous httpx client, so these tests start the
FastAPI app with uvicorn on a free localhost port (in a thread)
instead of using httpx's ASGITransport, which in httpx 0.29 only
supports async clients.
"""

import socket
import threading
import time

import httpx
import pytest
import uvicorn

from quantencrypt.api import create_app
from quantencrypt.sdk import QuantEncryptClient

ADMIN = "test-admin-key"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture(scope="module")
def server_url():
    app = create_app(admin_key=ADMIN)
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    with httpx.Client(timeout=5, trust_env=False) as client:
        for _ in range(100):
            try:
                if client.get(f"{base}/health").status_code == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("test server did not start")
    yield base
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture()
def admin_client(server_url):
    with QuantEncryptClient(server_url, admin_key=ADMIN) as client:
        yield client


def test_sdk_health_and_customer_flow(server_url, admin_client):
    assert admin_client.health()["status"] == "ok"
    created = admin_client.create_customer("globex")
    assert created["api_key"].startswith("qk_")

    with QuantEncryptClient(server_url, api_key=created["api_key"]) as client:
        envelope = client.encrypt("sdk round trip")
        assert client.decrypt(envelope) == "sdk round trip"
        keys = client.my_keys()
        assert keys["customer_id"] == created["customer_id"]

    entries = admin_client.audit_log()
    assert any(e["action"] == "encrypt" for e in entries)


def test_sdk_wrong_key_raises(server_url):
    with QuantEncryptClient(server_url, api_key="qk_wrong") as client:
        with pytest.raises(RuntimeError, match="401"):
            client.encrypt("nope")


def test_sdk_rotate_and_revoke(admin_client):
    created = admin_client.create_customer("initech")
    rotated = admin_client.rotate_key(created["customer_id"])
    assert rotated["api_key"] != created["api_key"]
    revoked = admin_client.revoke_customer(created["customer_id"])
    assert revoked["revoked"] is True
