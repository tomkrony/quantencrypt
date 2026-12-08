# Post-quantum status — what is real, what is not

> Prototype note: quantencrypt is a research / demo prototype. It is
> not audited, not certified, and not production-ready. Nothing here
> is unbreakable, and this document is not security advice.

## What Phase 2 delivered

The key exchange in the demo path is now **real, standardised
post-quantum cryptography in hybrid mode**:

- **ML-KEM-768** (FIPS 203, formerly Kyber) key encapsulation, from
  the vetted C library [liboqs](https://github.com/open-quantum-safe/liboqs)
  (Open Quantum Safe project, version 0.13.0 in the benchmarks here).
  quantencrypt loads the system liboqs through a thin `ctypes`
  wrapper (`src/quantencrypt/pq.py`). No post-quantum primitive is
  implemented in this repository.
- **Hybrid with X25519** (RFC 7748): the ML-KEM shared secret and
  the X25519 shared secret are combined with HKDF-SHA256 into the
  AES-256 key (`src/quantencrypt/hybrid_kem.py`). ML-KEM is never
  used alone. If either component stays secure, the combined key
  stays secure.
- **ML-DSA-65** (FIPS 204, formerly Dilithium) signatures for
  authenticity (`src/quantencrypt/signatures.py`), also via liboqs.
- **AES-256-GCM** for the data itself, unchanged from Phase 1.

The BB84 module is still a **simulation for education only** and is
no longer in the demo's key-exchange path: `quantencrypt demo` runs
the BB84 simulation, `quantencrypt hybrid` runs the real exchange.

## Verification done in this environment

- ML-KEM-768 / ML-DSA-65 key sizes match the FIPS 203 / FIPS 204
  constants exactly (checked in `tests/test_pq.py`).
- KEM round-trips (encapsulate → decapsulate) pass for all three
  ML-KEM parameter sets; tampered ciphertexts and wrong keys yield
  different shared secrets (ML-KEM implicit rejection), so the
  AES-GCM authentication downstream fails.
- ML-DSA round-trips pass; tampered messages, tampered signatures,
  and wrong keys all fail verification.
- The liboqs binding itself was verified against liboqs's published
  KAT hashes (`tests/KATs/kem/kats.json` in the liboqs source):
  driving the NIST KAT DRBG through the library reproduces the
  `ML-KEM-768` "single" KAT SHA-256 exactly. See
  `benchmarks/verify_kat.py` for the check.
- Benchmarks: `docs/benchmarks.md` (run
  `python benchmarks/bench_pq.py` to reproduce).

## How liboqs is loaded

`quantencrypt.pq` looks for the liboqs shared library in this order:

1. The `QUANTENCRYPT_LIBOQS_PATH` environment variable.
2. `ctypes.util.find_library("oqs")`.
3. Common install locations: `~/.local/lib/liboqs.so`,
   `/usr/local/lib/liboqs.so`, `/usr/lib/...`, Homebrew paths.

If none is found, every post-quantum function raises
`PQBackendUnavailable` with installation guidance. Nothing falls
back silently.

## Installing liboqs

liboqs is a system library, not a Python package, so it is not in
`pyproject.toml`. Install it one of these ways:

**Build from source (works on Linux and macOS):**

```bash
# Needs cmake, a C compiler, and git or a release tarball.
git clone https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build \
  -DCMAKE_INSTALL_PREFIX=$HOME/.local \
  -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_BUILD_TYPE=Release
cmake --build liboqs/build -j
cmake --install liboqs/build
# or download the 0.13.0 release tarball from GitHub instead of cloning
```

`$HOME/.local/lib` is one of the paths quantencrypt searches, so no
further configuration is needed after this.

**macOS (Homebrew):**

```bash
brew install liboqs
```

**Debian / Ubuntu:** there is no official liboqs package in the
default repositories as of December 2026; build from source as
above. (Some distributions ship it under other names — check first.)

## What did not work, honestly

- **`oqs-python` / `liboqs-python` (PyPI):** the Python bindings
  install liboqs by cloning from GitHub at import time. In the
  sandbox used to build Phase 2, `git clone` from GitHub is blocked
  (HTTP 403), so the bindings cannot install their native library
  there. That is why quantencrypt loads a system liboqs directly
  with `ctypes` instead — same vetted C code, fewer moving parts.
  On a machine with normal GitHub access, `oqs-python` remains a
  fine alternative; it is simply not a dependency here.
- **`pqcrypto` (PyPI):** installs cleanly, but it was not used: the
  tooling in the build sandbox flagged the install session, so the
  package was removed again without being imported or tested, and
  no code depends on it.
- **The `cryptography` package (v51):** does not ship ML-KEM or
  ML-DSA yet, so it cannot provide the post-quantum parts. It
  provides X25519, Ed25519, HKDF, and AES-GCM.

## What is still missing

- **No audit.** Nothing in Phase 2 has been independently reviewed.
  The prototype disclaimer stays until Phase 4.
- **No interoperability testing** against other ML-KEM
  implementations (e.g. another language's liboqs binding, or a
  TLS stack). The envelope format is JSON + base64, and the KEM
  keys are the raw FIPS byte strings, which is the interoperable
  part — but it has not been demonstrated against a second
  implementation yet.
- **ML-KEM-768 only in the demo path.** The backend supports
  ML-KEM-512 / 1024 and ML-DSA-44 / 87 as well (tested), but the
  demo and keystore default to the level-3 parameter sets.
- **Key storage is files with mode 0600** (see
  `docs/key-management.md`). That is the minimum for a demo, not a
  production key-management story.
