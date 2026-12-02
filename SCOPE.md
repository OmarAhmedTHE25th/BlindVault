# Project & Security Scope

This document defines the technical scope, supported platforms, security boundaries, and explicit non-goals of **BlindVault**. For vulnerability reporting procedures and disclosure timelines, see [SECURITY.md](SECURITY.md).

---

## 1. Mission & Core Scope

**BlindVault** is a C++20 zero-knowledge RegTech storage gateway and mutual-TLS 1.3 transfer engine designed to sit inside a trusted on-premise bank or enterprise perimeter and offload encrypted, tokenized transaction batches to untrusted commodity cloud storage.

### In-Scope Components

| Component | Paths | Responsibility |
| --- | --- | --- |
| **At-Rest Cryptography (`BVL3` / `BVL2`)** | `include/vault/at_rest_crypto.hpp`, `src/vault/at_rest_crypto.cpp` | Chunked streaming AES-256-GCM (64 KiB fixed frames, per-chunk deterministic nonces, blob-name/index/final AAD binding), legacy `BVL2` read compatibility, RAII `SecretKey`/`SecretBuffer`/`SecureString` zeroization, atomic `0600` / Windows owner-only DACL file I/O. |
| **Streaming Tokenizer & CSV Parser** | `include/vault/tokenizer.hpp`, `src/vault/tokenizer.cpp` | Bounded-memory RFC 4180 `CsvStreamParser` (`max_field_bytes`, `max_record_bytes`, `max_columns`), 128-bit HMAC-SHA256 PII tokenization with deterministic collision resolution, spoofed `TOK_` prefix validation, IP redaction, encrypted `BVTK` token vault persistence. |
| **KMS & PKCS#11 HSM Provider** | `include/vault/kms_provider.hpp`, `src/vault/kms_provider.cpp` | RFC 3394 AES-256 DEK wrapping, non-extractable PKCS#11 v2.40 HSM integration (POSIX/Linux), local `0600` software KMS fallback, crash-safe Master KEK rotation (`rotation.journal`). |
| **Metadata Index, Audit Log & Quorum Gate** | `include/vault/vault_index.hpp`, `src/vault/vault_index.cpp`, `include/vault/vault_gateway.hpp`, `src/vault/vault_gateway.cpp` | HMAC-authenticated `vault_index.tsv`, hash-chained `regtech_audit.log` with control-character sanitization, replay-proof offline Ed25519 2-of-3 Compliance Officer Quorum (`*.pub` only on gateway). |
| **2-of-3 Erasure Sharding (Local & S3)** | `include/vault/erasure_shard_backend.hpp`, `include/vault/s3_shard_backend.hpp`, `src/vault/s3_shard_backend.cpp` | 2-of-3 XOR erasure sharding, AWS SigV4 request signing, HTTPS CA + RFC 2818 hostname verification (`ssl::host_name_verification`), automatic shard recovery. |
| **Mutual TLS 1.3 Transport & Control Client** | `include/security/`, `src/security/`, `include/transport/`, `src/transport/` | TLS 1.3-only peer transfer with SHA-256 certificate fingerprint allowlisting, header/filename validation, disk budget enforcement, `ControlClient` (`wss://` / `https://` with hostname verification) and Ed25519-signed `BVST` UDP reflection verification. |
| **CLI & Qt 6 Desktop Console** | `src/main.cpp`, `gui/` | Operator CLI (`BlindVault`) and 3-tab Qt 6 RegTech operations desktop UI (`BlindVault_GUI`). |
| **Build, CI & Release Pipeline** | `CMakeLists.txt`, `Dockerfile`, `.github/workflows/` | Hardened C++20 builds (`P2P_HARDENING=ON`), ASan/UBSan, libFuzzer (`fuzz/fuzz_validation.cpp`), SoftHSMv2 CI, CodeQL, `cppcheck`, Cosign keyless signing, and SLSA build provenance. |

---

## 2. Supported Platforms & Dependencies

- **Operating Systems:**
  - **Linux (Primary / Production):** Ubuntu 24.04 LTS (x86_64), GCC 13+ or Clang 18+, PKCS#11 HSM (`dlopen`) supported.
  - **Windows (Supported):** Windows 10/11 / Server 2022 (x64), MSVC 2022 (Visual Studio 17), owner-only protected DACL file creation supported. *(PKCS#11 HSM is POSIX-only; Windows uses `LocalSoftwareKmsProvider`.)*
- **Core Runtime Dependencies:** OpenSSL 3.0+, Boost (Asio, Beast, JSON, System), Qt 6 (optional, GUI only).
- **Minimum Protocol Versions:** TLS 1.3 for all P2P transfers (TLS 1.2 and below are unconditionally rejected).

---

## 3. Security & Audit Scope

### In-Scope Security Properties (High Priority)
- Confidentiality and integrity of at-rest `BVL3`/`BVL2`/`BVTK` envelopes and wrapped DEKs.
- Prevention of PII leakage to untrusted cloud storage nodes, audit logs, or unencrypted staging files.
- Enforcement of 2-of-3 offline Ed25519 quorum authorization, single-use challenge nonces, and expiry checks.
- Tamper evidence of `vault_index.tsv` and `regtech_audit.log` (including log injection / delimiter corruption).
- Transport authentication (mTLS 1.3 fingerprint pinning, TLS CA + hostname verification on S3 and control-plane clients).
- Memory safety, bounded parser memory (`O(1)` w.r.t. file size), path traversal prevention, and exception-safe secret zeroization.

### Explicitly Out of Scope
- **Companion Control Plane Server (`blindvault-control`):** Maintained in its own repository (<https://github.com/OmarAhmedTHE25th/BlindVault-Control>) with its own test suite and security scope.
- **Compromised Trusted Perimeter Host / Physical Access:** If an attacker already has root/SYSTEM access to the live gateway host while plaintext PII is being ingested or re-hydrated in memory, live process memory extraction is outside the threat model (though offline quorum keys `*.priv` and non-extractable HSM KEKs remain protected).
- **External Infrastructure & Third-Party Services:** Vulnerabilities solely in upstream OpenSSL, Boost, Qt, MinIO/S3 providers, or OS kernels (unless caused by BlindVault's misuse of those libraries).
- **Static Documentation Site & Benchmarks:** Cosmetic issues in `docs/`, `benchmark_results.json`, or synthetic data generators (`generate_synthetic_cbe_batch`) that have no security impact on the production engine.
- **Availability / Volumetric Network DDoS:** Network-layer volumetric DoS against exposed ports is expected to be mitigated at the perimeter firewall/load balancer. (Application-level memory/disk exhaustion bugs—such as unbounded CSV fields or missing disk budgets—*are* in scope.)
- **Interrupted Transfer Resume:** Resuming partial `.part` uploads after disconnect is intentionally unsupported; interrupted transfers are discarded and retried from byte 0.

---

## 4. Related Documents

- [README.md](README.md) — Architecture, threat model, CLI usage, and build instructions.
- [PROJECT_GUIDE.md](PROJECT_GUIDE.md) — Plain-English walkthrough of the codebase.
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting and disclosure policy.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution workflow and coding/security standards.
- [CHANGELOG.md](CHANGELOG.md) — Version history and security release notes.
