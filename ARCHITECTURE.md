# Architecture

**BlindVault** is a C++20 zero-knowledge RegTech storage gateway and mutual-TLS 1.3 file transfer engine. Its core architectural invariant is strict separation between **identity, key custody, and governance** (inside the trusted on-premise perimeter) and **bulk encrypted storage** (offloaded to commodity cloud storage).

---

## 1. System Topology

```mermaid
flowchart LR
    subgraph Officers["Offline Compliance Officers (Air-Gapped)"]
        O1["Officer 1 (.priv)"]
        O2["Officer 2 (.priv)"]
        O3["Officer 3 (.priv)"]
    end

    subgraph Bank["Trusted On-Premise Perimeter"]
        CSV["Core Banking CSV"] --> Parser["CsvStreamParser<br/>(RFC 4180, O(1) RAM)"]
        Parser --> Tok["TokenVault<br/>(128-bit HMAC + BVTK)"]
        Tok --> Enc["AtRestCrypto<br/>(BVL3 64 KiB AEAD)"]
        Enc --> KMS["KMS / PKCS#11 HSM<br/>(RFC 3394 KEK Wrap)"]
        KMS --> Idx["MetadataIndex & QuorumGate<br/>(HMAC Index + Chained Audit)"]
        Enc --> Shards["2-of-3 XOR Erasure Shards<br/>(Local or Multi-Bucket S3)"]
    end

    O1 & O2 -.->|"Detached Ed25519 Signatures"| Idx
    Enc --> Client["ClientNode / ControlClient<br/>(mTLS 1.3 + Optional Relay)"]
    Client -->|"64 KiB-Aligned Ciphertext Only"| Cloud["Cloud Vault Node (ServerNode)<br/>Zero-Knowledge Storage"]
```

---

## 2. Core Subsystems

### 2.1 Streaming CSV Parser & Tokenizer (`include/vault/tokenizer.hpp`, `src/vault/tokenizer.cpp`)
- **`CsvStreamParser`:** Character-by-character RFC 4180 state machine handling multi-line quoted fields (`\n`, `\r\n`), escaped quotes (`""`), strict 8-column schema enforcement, and configurable memory caps (`CsvParserLimits`: default `max_field_bytes = 64 KiB`, `max_record_bytes = 1 MiB`, `max_columns = 64`). Memory usage is `O(1)` with respect to total input file size, bounded by `max_record_bytes`.
- **`TokenVault`:** Deterministic 128-bit HMAC-SHA256 tokenization (`TOK_<32-hex>`) using a KMS-derived pepper, with explicit collision resolution on `reverse_map_` and strict two-step validation against spoofed `TOK_` prefixes. Persists mappings atomically to `vault_tokens.enc` (`BVTK` envelope) using RAII `SecureString` buffers.

### 2.2 At-Rest Streaming Encryption (`include/vault/at_rest_crypto.hpp`, `src/vault/at_rest_crypto.cpp`)
- **`BVL3` Streaming AEAD:** Encrypts tokenized CSV streams in fixed 64 KiB (`65,536`-byte) AES-256-GCM frames with deterministic per-chunk nonces and AAD binding `(blob_name || chunk_index || is_final)`. Maintains `O(1)` memory per stream and auto-detects legacy `BVL2` blobs on read.
- **Transactional File Staging:** `decrypt_stream_to_file_atomic()` stages decrypted frames into a private temporary file (`0600` on POSIX via `open(O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW)`, owner-only protected DACL on Windows via `CreateFileW(CREATE_NEW, ...)`), `fsync`s before closing, and atomically renames only after final-frame authentication succeeds.
- **Secret Hygiene:** Move-only `SecretKey`, `SecretBuffer`, and `SecureString` wipe their full allocated capacity via `OPENSSL_cleanse()` on destruction and move.

### 2.3 Key Management & HSM (`include/vault/kms_provider.hpp`, `src/vault/kms_provider.cpp`)
- **`KeyManagementProvider`:** Pluggable interface for RFC 3394 AES-256 key wrapping/unwrapping and domain-separated HMAC derivation (`blindvault:index-auth:v1`, `blindvault:audit-auth:v1`, `blindvault:token-pepper:v1`).
- **`Pkcs11HsmProvider` (POSIX/Linux):** Dynamically loads any PKCS#11 v2.40 module (`BLINDVAULT_PKCS11_MODULE`) via `dlopen`, enforces `CKA_EXTRACTABLE=FALSE`, and executes wrapping and HMAC operations inside the HSM boundary.
- **`LocalSoftwareKmsProvider`:** Cross-platform software fallback storing `hsm_master.kek` with owner-only permissions.
- **Crash-Safe KEK Rotation:** `GatewayEngine::rotate_master_kek()` writes a `rotation.journal` and `.rotation_backup` before re-wrapping DEKs, re-encrypting `vault_tokens.enc`, and re-signing `vault_index.tsv` / `regtech_audit.log`, automatically rolling back on startup if interrupted.

### 2.4 Metadata Index, Audit Log & Quorum Gate (`include/vault/vault_index.hpp`, `src/vault/vault_index.cpp`)
- **`MetadataIndex`:** Persists `BLOB`, `MAP`, and `CHAL` records to `vault_index.tsv` authenticated by an end-of-file HMAC-SHA256 MAC.
- **Hash-Chained Audit Log:** Appends TSV events to `regtech_audit.log` where each entry's HMAC binds `(seq | timestamp | action | detail | prev_mac)`. Control characters are rejected at the gateway boundary and escaped in the audit writer to prevent log injection.
- **`QuorumGate`:** Loads only officer Ed25519 public keys (`*.pub`) from `<state_dir>/officers/`. Verifies detached 64-byte Ed25519 signatures over `(officer_id|target_token|blob_name|wrapped_dek_hex|challenge_nonce_hex|expires_utc)` and consumes challenges single-use.

### 2.5 2-of-3 Erasure Sharding (`include/vault/erasure_shard_backend.hpp`, `src/vault/s3_shard_backend.cpp`)
- Splits every encrypted `.enc` blob into 3 shards (2 data halves + 1 XOR parity shard).
- Supports `LocalErasureShardBackend` and `S3MultiBucketShardBackend` (AWS SigV4 `PUT`/`GET`/`HEAD` over HTTP/HTTPS with CA and RFC 2818 hostname verification).
- On `auditor_query()`, if the primary `.enc` blob is missing or fails GCM verification, `GatewayEngine` reconstructs it from any 2 surviving shards and records a `SHARD_RECOVERY` audit event.

### 2.6 Mutual TLS 1.3 Transport & Control Plane (`include/transport/`, `include/security/`)
- **`ServerNode` / `ServerSession` / `ClientNode`:** Boost.Asio + OpenSSL 3 TLS 1.3-only peer transfer with SHA-256 certificate fingerprint allowlisting (`TrustStore`), wire header & filename validation (`validation.hpp`), disk space reservation (`DiskBudget`), and atomic `.part` staging.
- **`ControlClient` & `RelayTcpBridge`:** Integrates with [blindvault-control](https://github.com/OmarAhmedTHE25th/BlindVault-Control) over `wss://` / `https://` (with CA + hostname verification), Ed25519-signed `BVST` UDP endpoint reflection, and opaque binary WebSocket relay bridging that preserves end-to-end mTLS 1.3.

---

## 3. Repository Layout

```text
CMakeLists.txt              Static core library (blindvault_core), CLI, GUI, tests, fuzzers, benchmarks
Dockerfile                  Multi-stage, non-root, digest-pinned container image for BlindVault CLI
include/
  vault/                    At-rest crypto, tokenizer, KMS/HSM, index/quorum, S3 shards, gateway engine
  security/                 Identity, trust store, TLS trust verdict, validation, disk budget
  transport/                mTLS 1.3 client/server/P2P, wire protocol, control-plane & relay client
src/                        Compiled C++20 implementations + CLI entry point (src/main.cpp)
gui/                        Optional Qt 6 RegTech desktop application
tests/                      GoogleTest unit & integration suites
fuzz/                       libFuzzer target and seed corpus
scripts/                    End-to-end mTLS 1.3 CLI test harness (e2e_test.sh)
```
