"""Tests for the prototype API (FastAPI, in-memory store)."""

import pytest
from fastapi.testclient import TestClient

from quantencrypt.api import create_app

ADMIN = "test-admin-key"


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        admin_key=ADMIN,
        store_dir=tmp_path / "store",
        audit_file=tmp_path / "audit.jsonl",
    )
    with TestClient(app) as test_client:
        yield test_client


def _create_customer(client, name="acme"):
    response = client.post(
        "/v1/customers",
        json={"name": name},
        headers={"X-Admin-Key": ADMIN},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["prototype"] is True
    assert body["audited"] is False


def test_create_and_list_customers(client):
    created = _create_customer(client, "acme")
    assert created["api_key"].startswith("qk_")
    assert created["customer_id"].startswith("cust_")
    # The API key is shown once; the list endpoint must not leak it.
    listed = client.get("/v1/customers", headers={"X-Admin-Key": ADMIN}).json()
    assert len(listed["customers"]) == 1
    assert "api_key" not in listed["customers"][0]


def test_admin_auth_required(client):
    assert client.get("/v1/customers").status_code == 401
    assert client.get(
        "/v1/customers", headers={"X-Admin-Key": "wrong"}
    ).status_code == 401


def test_encrypt_decrypt_round_trip(client):
    created = _create_customer(client)
    headers = {"X-API-Key": created["api_key"]}
    enc = client.post("/v1/encrypt", json={"plaintext": "hello"}, headers=headers)
    assert enc.status_code == 200, enc.text
    dec = client.post("/v1/decrypt", json={"envelope": enc.json()}, headers=headers)
    assert dec.status_code == 200, dec.text
    assert dec.json()["plaintext"] == "hello"


def test_customer_auth_required(client):
    assert client.post("/v1/encrypt", json={"plaintext": "x"}).status_code == 401
    assert client.post(
        "/v1/encrypt",
        json={"plaintext": "x"},
        headers={"X-API-Key": "qk_wrong"},
    ).status_code == 401


def test_tampered_envelope_fails(client):
    created = _create_customer(client)
    headers = {"X-API-Key": created["api_key"]}
    enc = client.post("/v1/encrypt", json={"plaintext": "hello"}, headers=headers).json()
    enc["ciphertext"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    response = client.post("/v1/decrypt", json={"envelope": enc}, headers=headers)
    assert response.status_code == 400


def test_rotate_key_old_key_stops_working(client):
    created = _create_customer(client)
    old_headers = {"X-API-Key": created["api_key"]}
    enc = client.post("/v1/encrypt", json={"plaintext": "before"}, headers=old_headers)
    assert enc.status_code == 200
    rotated = client.post(
        f"/v1/customers/{created['customer_id']}/rotate",
        headers={"X-Admin-Key": ADMIN},
    )
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["api_key"] != created["api_key"]
    # Old API key is revoked immediately.
    assert client.post(
        "/v1/encrypt", json={"plaintext": "x"}, headers=old_headers
    ).status_code == 401
    # New key works, and the pre-rotation envelope still decrypts (grace).
    new_headers = {"X-API-Key": rotated.json()["api_key"]}
    dec = client.post(
        "/v1/decrypt", json={"envelope": enc.json()}, headers=new_headers
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "before"


def test_revoke_customer(client):
    created = _create_customer(client)
    headers = {"X-API-Key": created["api_key"]}
    response = client.post(
        f"/v1/customers/{created['customer_id']}/revoke",
        headers={"X-Admin-Key": ADMIN},
    )
    assert response.status_code == 200
    assert response.json()["revoked"] is True
    assert client.post(
        "/v1/encrypt", json={"plaintext": "x"}, headers=headers
    ).status_code == 401


def test_audit_log_records_actions(client):
    created = _create_customer(client)
    headers = {"X-API-Key": created["api_key"]}
    client.post("/v1/encrypt", json={"plaintext": "hello"}, headers=headers)
    entries = client.get("/v1/audit", headers={"X-Admin-Key": ADMIN}).json()["entries"]
    actions = [e["action"] for e in entries]
    assert "customer.create" in actions
    assert "encrypt" in actions
    # The audit log must never contain plaintext or API keys.
    blob = str(entries)
    assert "hello" not in blob
    assert created["api_key"] not in blob
