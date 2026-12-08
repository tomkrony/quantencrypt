"""Python SDK client for the quantencrypt prototype API.

A thin wrapper around :mod:`httpx` for the endpoints in
:mod:`quantencrypt.api`. It does not do any cryptography itself:
encryption and decryption happen server-side in the prototype
API, using the caller's per-customer key bundle. That means the
plaintext travels to the server — which is exactly why this API
is a prototype, not a product: a production SDK would seal
messages client-side. See ``docs/audit-readiness.md``.

Example::

    from quantencrypt.sdk import QuantEncryptClient

    with QuantEncryptClient("http://127.0.0.1:8000", api_key="qk_...") as client:
        envelope = client.encrypt("Hello, quantum-safe world!")
        print(client.decrypt(envelope))

For tests, pass an ``httpx.ASGITransport`` for a FastAPI app
instead of a real server::

    transport = httpx.ASGITransport(app=create_app(admin_key="test"))
    client = QuantEncryptClient("http://test", api_key=key, transport=transport)
"""

from __future__ import annotations

from typing import Any

import httpx


class QuantEncryptClient:
    """Client for the quantencrypt prototype API."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        admin_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.admin_key = admin_key
        headers: dict[str, str] = {}
        if api_key:
            headers["X-API-Key"] = api_key
        if admin_key:
            headers["X-Admin-Key"] = admin_key
        # trust_env=False: the API is usually on localhost, and
        # environment proxy variables must not route local API
        # calls (or their credentials) through an egress proxy.
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=headers,
            transport=transport,
            timeout=timeout,
            trust_env=False,
        )

    # -- context manager ---------------------------------------------
    def __enter__(self) -> "QuantEncryptClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # -- helpers ------------------------------------------------------
    def _check(self, response: httpx.Response) -> dict[str, Any]:
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            detail = ""
            try:
                detail = exc.response.json().get("detail", "")
            except Exception:
                detail = exc.response.text
            raise RuntimeError(
                f"API request failed ({exc.response.status_code}): {detail}"
            ) from exc
        return response.json()

    # -- endpoints ----------------------------------------------------
    def health(self) -> dict[str, Any]:
        return self._check(self._client.get("/health"))

    def create_customer(self, name: str, with_pq: bool = True) -> dict[str, Any]:
        """Create a customer (admin key required). Returns the API key once."""
        return self._check(
            self._client.post(
                "/v1/customers", json={"name": name, "with_pq": with_pq}
            )
        )

    def list_customers(self) -> list[dict[str, Any]]:
        return self._check(self._client.get("/v1/customers"))["customers"]

    def rotate_key(self, customer_id: str) -> dict[str, Any]:
        """Rotate a customer's API key and key bundle (admin)."""
        return self._check(
            self._client.post(f"/v1/customers/{customer_id}/rotate")
        )

    def revoke_customer(self, customer_id: str) -> dict[str, Any]:
        """Revoke a customer's API key (admin)."""
        return self._check(
            self._client.post(f"/v1/customers/{customer_id}/revoke")
        )

    def my_keys(self) -> dict[str, Any]:
        return self._check(self._client.get("/v1/keys"))

    def encrypt(self, plaintext: str) -> dict[str, Any]:
        """Seal ``plaintext`` for this customer; returns the envelope."""
        return self._check(
            self._client.post("/v1/encrypt", json={"plaintext": plaintext})
        )

    def decrypt(self, envelope: dict[str, Any]) -> str:
        """Open an envelope sealed for this customer."""
        return self._check(
            self._client.post("/v1/decrypt", json={"envelope": envelope})
        )["plaintext"]

    def audit_log(self) -> list[dict[str, Any]]:
        """Read the audit log (admin key required)."""
        return self._check(self._client.get("/v1/audit"))["entries"]


__all__ = ["QuantEncryptClient"]
