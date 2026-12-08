# Key management — generation, rotation, and storage

> Prototype note: quantencrypt is a research / demo prototype. It is
> not audited, not certified, and not production-ready. This document
> is guidance for the demo, not a security policy for real secrets.

## What a key bundle is

A bundle (see `src/quantencrypt/keymgmt.py`, class `KeyStore`) is
one identity's keys, stored as files in a directory:

| File | Contents |
|---|---|
| `<name>.kem.pk` / `<name>.kem.sk` | ML-KEM-768 public / secret key (raw bytes) |
| `<name>.x25519.pk` / `<name>.x25519.sk` | X25519 public / secret key (raw 32 bytes) |
| `<name>.mldsa.pk` / `<name>.mldsa.sk` | ML-DSA-65 public / secret key (raw bytes) |
| `<name>.ed25519.pk` / `<name>.ed25519.sk` | Ed25519 public / secret key (raw 32 bytes) |
| `<name>.meta.json` | Algorithms, key id, creation time |

The key id is the first 16 hex characters of SHA-256 over the
public keys — a fingerprint for telling bundles apart, not a
security mechanism.

## Generation

```bash
python examples/encrypt_file_pq.py genkeys keys/alice
```

- Keys are generated with the operating system's random source
  (via liboqs and the `cryptography` package) — never with a seed,
  except in tests where `kem_keypair_derand` is used explicitly.
- A fresh bundle is generated per identity and per environment.
  Do not copy one bundle between environments.
- The post-quantum keys need liboqs (see `docs/pqc-status.md`).
  `genkeys --classical-only` makes an X25519-only bundle for
  machines without liboqs; its metadata says so, and envelopes
  sealed to it are labelled `classical-only-x25519`.

## Storage

The code enforces the minimum for files on disk:

- **Secret-key files are written with mode `0600`** (owner
  read/write only), whatever the umask is.
- **Loading refuses secret files readable by group or others**
  on POSIX systems (`chmod 600 <file>` fixes it).
- **Never commit a keystore.** Add keystore directories to
  `.gitignore`, and keep them out of backups that other people can
  read.

For anything beyond a demo, files on disk are not enough:

- Use the operating system's keychain (macOS Keychain, Windows
  DPAPI / Credential Manager, Linux kernel keyring or
  `libsecret`), a cloud KMS (AWS KMS, Google Cloud KMS, Azure Key
  Vault), or an HSM.
- Keep secret keys out of logs, crash reports, and error messages.
  This codebase never prints key material.
- Separate keys per environment (development, staging,
  production) and per purpose (encryption vs. signing).

## Rotation

```bash
python examples/encrypt_file_pq.py rotate keys/alice
```

Rotation (`KeyStore.rotate`):

1. Moves the current bundle aside as `<name>.previous.*`.
2. Generates a fresh current bundle with a new key id.

**Grace period:** envelopes sealed to the old keys still open.
`KeyStore.open_with_grace` tries the current bundle first, then
the previous one. That is what makes rotation safe — messages
sealed just before a rotation do not become unreadable.

**Ending the grace period:** delete the `<name>.previous.*`
files. After that, anything sealed to the old keys is
unrecoverable — which is the point of rotation, so only do it
once you are sure nothing still needs the old keys.

**How often:** there is no fixed schedule in the demo. A
reasonable starting point for a real deployment is to rotate
encryption keys at least yearly, and immediately if a key is
suspected compromised. Signing keys should be rotated on the
same schedule, and old signatures remain verifiable with the
old public key, which you should keep (public keys are not
secret) even after deleting the old secret key.

## Compromise

If a secret key is exposed:

1. Rotate immediately (`rotate` above).
2. Treat everything sealed to the old keys as potentially read —
   re-encrypt it under the new keys.
3. Treat signatures made with the old signing key as
   untrustworthy from the exposure time onwards.
4. Delete the old secret key files once the grace period is over.

## What this does not do (yet)

- No revocation list or key transparency log (Phase 4).
- No hardware-backed keys (HSM / TPM).
- No multi-party / threshold key handling.
- No automated rotation schedule — rotation is a manual command
  in the demo.
