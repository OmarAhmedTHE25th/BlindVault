# Changelog

All notable changes to **BlindVault** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Enforced TLS server hostname verification (`boost::asio::ssl::host_name_verification`) in `S3MultiBucketShardBackend` (`OSS-2026-WSRYE5FT` / CWE-297) and `ControlClient` (`OSS-2026-35BW9ZDZ` / CWE-297).
- Rejected ASCII control characters in `GatewayEngine::auditor_query()` (`auditor_id`) and `GatewayEngine::resolve_to_token()` (`TOK_*`), and added defense-in-depth control-character escaping in `MetadataIndex::append_chained_audit_unlocked()` (`OSS-2026-R535M5DV` / CWE-117).
- Hardened temporary staging file creation in `decrypt_stream_to_file_atomic()` with atomic `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`) on POSIX and protected owner-only DACLs on Windows, and cleansed full allocated `SecureString` capacity in streaming CSV sanitization paths.
- Added OpenSSF Best Practices compliance: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, Dependabot automation, CodeQL SAST, `cppcheck`, OpenSSF Scorecard workflow, SHA-pinned GitHub Actions, SHA-256 pinned `FetchContent` archives, SLSA build provenance attestations on releases, and default compiler/linker hardening flags (`P2P_HARDENING=ON`).

## [2.2.1] - 2026-11-23

### Added
- RFC 4180 compliant streaming CSV parser (`CsvStreamParser`) with configurable memory bounds (`max_field_bytes`, `max_record_bytes`, `max_columns`) and strict 8-column schema validation.
- 128-bit HMAC-SHA256 tokenization with deterministic collision resolution and strict `TOK_` prefix validation.
- RAII `SecureString` wrapper guaranteeing exception-safe `OPENSSL_cleanse()` zeroization.
- Atomic, durable `write_secret_file_0600()` on POSIX (`open(O_CREAT|O_EXCL|O_WRONLY, 0600)` + `fsync` + atomic `rename` + parent dir `fsync`) and owner-only protected DACL creation on Windows.
- Live WSL CLI and GoogleTest terminal screenshots in `README.md` and `docs/`.

## [2.2.0] - 2026-11-20

### Added
- Streaming chunked AES-256-GCM (`BVL3`) at-rest encryption with 64 KiB fixed frames and automatic legacy `BVL2` decryption.
- Multi-bucket S3 2-of-3 XOR erasure sharding (`S3MultiBucketShardBackend`) with AWS SigV4 signing.
- PKCS#11 Hardware Security Module (`Pkcs11HsmProvider`) with SoftHSMv2 CI verification and crash-safe Master KEK rotation.
- Replay-proof offline Ed25519 2-of-3 Compliance Officer Quorum Gate with hash-chained `regtech_audit.log`.
- `ControlClient` and `RelayTcpBridge` integration for `blindvault-control` NAT traversal and encrypted relay.
