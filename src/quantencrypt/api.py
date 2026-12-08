"""Prototype hosted API — FastAPI service (prototype, unaudited).

This is the Phase 4 *product scaffolding*: a small hosted service
that wraps the Phase 2 hybrid encryption behind per-customer API
keys, with audit logging, key rotation and revocation. It is a
prototype, not a product:

- API keys and customer key bundles live in server memory / a
  local directory (see :mod:`quantencrypt.keymgmt`), not in a
  database, KMS or HSM. Secret-key files are mode 0600, but this
  is still only demo-grade storage.
- The admin key is a single shared secret, generated at startup
  unless one is supplied. That is not real access control.
- There is no rate limiting, no TLS termination here (run behind
  a TLS-terminating proxy), no multi-tenancy isolation beyond the
  per-customer key bundles, and no security audit. The prototype
  disclaimer in README.md stays until an independent audit is
  complete — see ``docs/audit-readiness.md``.
- Audit logging is an append-only in-memory list plus, when an
  ``audit_file`` is given, a JSON-lines file. It records who did
  what and whether it worked; it never records plaintext, API
  keys, or secret keys.

Endpoints (all JSON):

- ``GET /health`` — no auth. Status, version, mode.
- ``POST /v1/customers`` — admin. Create a customer; returns the
  API key **once** (it is stored only as a SHA-256 hash).
- ``GET /v1/customers`` — admin. List customers (no keys).
- ``GET /v1/customers/{customer_id}`` — admin.
- ``POST /v1/customers/{customer_id}/rotate`` — admin. Issues a
  new API key and a new key bundle; the old API key is revoked
  immediately, and envelopes sealed to the old bundle can still
  be opened during the grace period (see keymgmt).
- ``POST /v1/customers/{customer_id}/revoke`` — admin. Revokes
  the customer's API key.
- ``GET /v1/keys`` — customer API key. Public-key info for the
  caller's bundle (key id, mode, algorithms).
- ``POST /v1/encrypt`` — customer API key. Seals a message for
  the caller and returns the envelope.
- ``POST /v1/decrypt`` — customer API key. Opens an envelope
  sealed for the caller.
- ``GET /v1/audit`` — admin. The audit log.

Run it with ``quantencrypt api`` (see :mod:`quantencrypt.cli`)
or ``uvicorn quantencrypt.api:app --host 127.0.0.1 --port 8000``.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request

from .hybrid_kem import HybridEnvelope
from .keymgmt import KeyStore

__version__ = "0.3.0"


def _hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Customer:
    """One API customer (prototype record, kept in memory)."""

    customer_id: str
    name: str
    key_hash: str
    key_prefix: str
    key_id: str
    mode: str
    created_at: str
    revoked: bool = False
    previous_key_hash: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "customer_id": self.customer_id,
            "name": self.name,
            "key_id": self.key_id,
            "key_prefix": self.key_prefix,
            "mode": self.mode,
            "created_at": self.created_at,
            "revoked": self.revoked,
        }


class ApiStore:
    """In-memory customer / key / audit state for the prototype API.

    Customer key bundles are held by a :class:`quantencrypt.keymgmt.KeyStore`
    in ``store_dir`` (a temporary directory by default). API keys
    themselves are stored only as SHA-256 hashes, and are shown to
    the caller exactly once, at creation / rotation.
    """

    def __init__(
        self,
        store_dir: str | Path | None = None,
        audit_file: str | Path | None = None,
    ) -> None:
        self.store_dir = Path(
            store_dir
            or tempfile.mkdtemp(prefix="quantencrypt-api-")
        )
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.keystore = KeyStore(self.store_dir)
        self.audit_file = Path(audit_file) if audit_file else None
        self.customers: dict[str, Customer] = {}
        self._by_hash: dict[str, str] = {}
        self.audit_log: list[dict[str, Any]] = []

    # -- audit -------------------------------------------------------
    def log(
        self,
        actor: str,
        action: str,
        ok: bool,
        detail: str = "",
    ) -> dict[str, Any]:
        entry = {
            "ts": _now(),
            "actor": actor,
            "action": action,
            "ok": ok,
            "detail": detail,
        }
        self.audit_log.append(entry)
        if self.audit_file is not None:
            with self.audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    # -- customers ----------------------------------------------------
    def create_customer(self, name: str, with_pq: bool = True) -> tuple[Customer, str]:
        if not name or not name.strip():
            raise ValueError("customer name must not be empty")
        customer_id = f"cust_{uuid.uuid4().hex[:12]}"
        bundle = self.keystore.generate(customer_id, with_pq=with_pq)
        api_key = f"qk_{secrets.token_urlsafe(32)}"
        customer = Customer(
            customer_id=customer_id,
            name=name.strip(),
            key_hash=_hash_key(api_key),
            key_prefix=api_key[:7],
            key_id=bundle.key_id,
            mode="hybrid" if bundle.has_pq else "classical-only-x25519",
            created_at=_now(),
        )
        self.customers[customer_id] = customer
        self._by_hash[customer.key_hash] = customer_id
        self.log(customer_id, "customer.create", True, f"name={name.strip()}")
        return customer, api_key

    def get_customer(self, customer_id: str) -> Customer:
        customer = self.customers.get(customer_id)
        if customer is None:
            raise KeyError(customer_id)
        return customer

    def authenticate(self, api_key: str | None) -> Customer:
        if not api_key:
            raise PermissionError("missing X-API-Key header")
        customer_id = self._by_hash.get(_hash_key(api_key))
        if customer_id is None:
            raise PermissionError("unknown API key")
        customer = self.customers[customer_id]
        if customer.revoked:
            raise PermissionError("API key revoked")
        return customer

    def rotate(self, customer_id: str) -> tuple[Customer, str]:
        customer = self.get_customer(customer_id)
        if customer.revoked:
            raise ValueError("cannot rotate a revoked customer")
        old_hash = customer.key_hash
        self.keystore.rotate(customer_id)
        bundle = self.keystore.load(customer_id)
        api_key = f"qk_{secrets.token_urlsafe(32)}"
        customer.previous_key_hash = old_hash
        del self._by_hash[old_hash]
        customer.key_hash = _hash_key(api_key)
        customer.key_prefix = api_key[:7]
        customer.key_id = bundle.key_id
        customer.mode = "hybrid" if bundle.has_pq else "classical-only-x25519"
        self._by_hash[customer.key_hash] = customer_id
        self.log(customer_id, "customer.rotate", True, f"new key_id={bundle.key_id}")
        return customer, api_key

    def revoke(self, customer_id: str) -> Customer:
        customer = self.get_customer(customer_id)
        customer.revoked = True
        self._by_hash.pop(customer.key_hash, None)
        self.log(customer_id, "customer.revoke", True)
        return customer


def create_app(
    admin_key: str | None = None,
    store_dir: str | Path | None = None,
    audit_file: str | Path | None = None,
) -> FastAPI:
    """Build the prototype API application.

    Args:
        admin_key: Shared secret for the admin endpoints. When
            omitted, a random one is generated and stored in
            ``app.state.admin_key`` — print it from there when
            starting the server, and treat it as a prototype
            credential, not production access control.
        store_dir: Directory for customer key bundles (a
            temporary directory by default).
        audit_file: Optional JSON-lines file the audit log is
            also appended to.
    """
    store = ApiStore(store_dir=store_dir, audit_file=audit_file)
    app = FastAPI(
        title="quantencrypt prototype API",
        description=(
            "Prototype hosted API for quantum-safe encryption. "
            "Not audited, not production-ready — see README.md."
        ),
        version=__version__,
    )
    app.state.store = store
    app.state.admin_key = admin_key or secrets.token_urlsafe(32)

    def require_admin(x_admin_key: str | None) -> None:
        if x_admin_key != app.state.admin_key:
            store.log("admin", "admin.auth", False, "bad or missing X-Admin-Key")
            raise HTTPException(status_code=401, detail="invalid admin key")

    def require_customer(x_api_key: str | None) -> Customer:
        try:
            return store.authenticate(x_api_key)
        except PermissionError as exc:
            store.log("unknown", "customer.auth", False, str(exc))
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "quantencrypt",
            "version": __version__,
            "prototype": True,
            "audited": False,
        }

    @app.post("/v1/customers", status_code=201)
    def create_customer(
        payload: dict[str, Any],
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        try:
            customer, api_key = store.create_customer(
                str(payload.get("name", "")),
                with_pq=bool(payload.get("with_pq", True)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        result = customer.public()
        result["api_key"] = api_key  # shown exactly once
        return result

    @app.get("/v1/customers")
    def list_customers(
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        return {"customers": [c.public() for c in store.customers.values()]}

    @app.get("/v1/customers/{customer_id}")
    def get_customer(
        customer_id: str,
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        try:
            return store.get_customer(customer_id).public()
        except KeyError:
            raise HTTPException(status_code=404, detail="unknown customer") from None

    @app.post("/v1/customers/{customer_id}/rotate")
    def rotate_customer(
        customer_id: str,
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        try:
            customer, api_key = store.rotate(customer_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="unknown customer") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        result = customer.public()
        result["api_key"] = api_key  # shown exactly once
        return result

    @app.post("/v1/customers/{customer_id}/revoke")
    def revoke_customer(
        customer_id: str,
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        try:
            customer = store.revoke(customer_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="unknown customer") from None
        return customer.public()

    @app.get("/v1/keys")
    def my_keys(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, Any]:
        customer = require_customer(x_api_key)
        bundle = store.keystore.load(customer.customer_id)
        return {
            "customer_id": customer.customer_id,
            "key_id": customer.key_id,
            "mode": customer.mode,
            "kem_algorithm": bundle.kem_algorithm,
            "mldsa_algorithm": bundle.mldsa_algorithm,
        }

    @app.post("/v1/encrypt")
    def encrypt_message(
        payload: dict[str, Any],
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, Any]:
        customer = require_customer(x_api_key)
        plaintext = payload.get("plaintext")
        if not isinstance(plaintext, str) or not plaintext:
            store.log(customer.customer_id, "encrypt", False, "empty plaintext")
            raise HTTPException(status_code=400, detail="plaintext must be a non-empty string")
        envelope = store.keystore.seal_for(customer.customer_id, plaintext)
        store.log(customer.customer_id, "encrypt", True, f"mode={envelope.mode}")
        return json.loads(envelope.to_json())

    @app.post("/v1/decrypt")
    def decrypt_message(
        payload: dict[str, Any],
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, Any]:
        customer = require_customer(x_api_key)
        try:
            envelope = HybridEnvelope.from_json(json.dumps(payload.get("envelope")))
        except (ValueError, TypeError) as exc:
            store.log(customer.customer_id, "decrypt", False, f"bad envelope: {exc}")
            raise HTTPException(status_code=400, detail=f"invalid envelope: {exc}") from exc
        try:
            plaintext = store.keystore.open_with_grace(customer.customer_id, envelope)
        except Exception as exc:  # wrong key / tampered ciphertext
            store.log(customer.customer_id, "decrypt", False, "authentication failed")
            raise HTTPException(status_code=400, detail="decryption failed") from exc
        store.log(customer.customer_id, "decrypt", True, f"mode={envelope.mode}")
        return {"plaintext": plaintext.decode("utf-8")}

    @app.get("/v1/audit")
    def audit_log(
        x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    ) -> dict[str, Any]:
        require_admin(x_admin_key)
        return {"entries": list(store.audit_log)}

    return app


# Default app instance, for `uvicorn quantencrypt.api:app`.
# The admin key is generated at import time; read it from
# ``app.state.admin_key`` after starting the server, or build
# your own app with ``create_app(admin_key=...)``.
app = create_app()


def main(argv: list[str] | None = None) -> int:
    """Run the prototype API server with uvicorn."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="quantencrypt-api",
        description="Run the quantencrypt prototype API server.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--admin-key", default=None,
                        help="Admin key (generated randomly if omitted; "
                             "printed on startup).")
    parser.add_argument("--store-dir", default=None)
    parser.add_argument("--audit-file", default=None)
    args = parser.parse_args(argv)

    import uvicorn

    application = create_app(
        admin_key=args.admin_key,
        store_dir=args.store_dir,
        audit_file=args.audit_file,
    )
    print("quantencrypt prototype API — NOT audited, NOT production-ready.")
    print(f"Listening on http://{args.host}:{args.port}")
    print(f"Admin key: {application.state.admin_key}")
    print("Keep this key secret; it is the only admin credential.")
    uvicorn.run(application, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["ApiStore", "Customer", "app", "create_app", "main"]
