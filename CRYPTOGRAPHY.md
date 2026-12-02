# Cryptography Specification

This document specifies the cryptographic primitives, key hierarchy, wire/envelope formats, and memory/file hardening mechanisms implemented in **BlindVault** (built on **OpenSSL 3.0+**).

---

## 1. Primitives Summary

| Function | Algorithm / Construction | Standard |
| --- | --- | --- |
| At-rest bulk encryption | AES-256-GCM (256-bit key, 96-bit nonce, 128-bit tag) | NIST SP 800-38D |
| Key wrapping (KEK → DEK) | AES-256 Key Wrap (`EVP_aes_256_wrap` / `CKM_AES_KEY_WRAP`) | RFC 3394 |
| PII tokenization | HMAC-SHA256 truncated to 128 bits (`TOK_<32-hex>`) + collision counter | RFC 2104 |
| Index & audit authentication | Domain-separated HMAC-SHA256 (`blindvault:index-auth:v1`, `blindvault:audit-auth:v1`) | RFC 2104 |
| Compliance quorum signatures | Ed25519 detached signatures (64 bytes) | RFC 8032 |
| UDP reflection verification | Ed25519 detached signatures over `BVST` packets | RFC 8032 |
| Peer transport security | Mutual TLS 1.3 (`TLS1_3_VERSION`), EC P-256 (`secp256r1`) identities, SHA-256 fingerprint pinning | RFC 8446 |
| File integrity check | SHA-256 streaming digest | FIPS 180-4 |
| CSPRNG | `RAND_bytes()` (OpenSSL 3 DRBG) | NIST SP 800-90A |
| Secret memory wiping | `OPENSSL_cleanse()` via RAII wrappers | OpenSSL 3 |

---

## 2. Key Hierarchy

1. **Master KEK (256-bit):**
   - **Production (PKCS#11 HSM):** Stored non-extractable (`CKA_EXTRACTABLE=FALSE`) inside the HSM token under label `blindvault-master-kek` (`CKK_AES`), alongside `blindvault-index-hmac` and `blindvault-audit-hmac` (`CKK_GENERIC_SECRET`).
   - **Software Fallback:** Stored in `<state_dir>/hsm_master.kek` with atomic owner-only permissions (`0600` on POSIX, protected owner+SYSTEM DACL on Windows).
2. **Per-Batch DEK (256-bit):** Generated freshly via `RAND_bytes(32)` per offloaded batch, wrapped under the Master KEK via RFC 3394 (40-byte wrapped output, 80 hex chars) before storing in `vault_index.tsv`, and wiped from RAM immediately after encryption.
3. **Tokenizer Pepper (256-bit):** Derived from the KMS (`blindvault:token-pepper:v1`) so identical PII produces deterministic 128-bit tokens within a vault without exposing raw values.
4. **Compliance Officer Keys (Ed25519):** Generated offline via `BlindVault officer-keygen`. Only `*.pub` files are installed on the gateway; `*.priv` files remain offline.

---

## 3. Envelope & Binary Formats

### 3.1 `BVL3` Chunked Streaming AEAD (`at_rest_crypto.hpp`)

- **Header (16 bytes):**
  - `[0..3]` Magic: ASCII `BVL3` (`0x42 0x56 0x4C 0x33`)
  - `[4..15]` `base_iv`: 12-byte CSPRNG base nonce
- **Frames (65,536 bytes / 64 KiB each):**
  - Each frame encrypts a 65,520-byte plaintext block: `[0..3]` big-endian `uint32_t` payload length (`0..65,516`) + payload bytes + CSPRNG random padding to 65,520 bytes.
  - **Per-Chunk Nonce (12 bytes):** `base_iv` XORed in its last 8 bytes with big-endian `uint64_t chunk_index` (`0, 1, 2, ...`).
  - **AAD:** `blob_name || uint64_be(chunk_index) || uint8(is_final)` — prevents blob swapping, frame reordering, and stream truncation.
  - **Ciphertext Frame:** 65,520 bytes ciphertext + 16-byte GCM authentication tag = 65,536 bytes.
- **Transactional Decryption Semantics:** `decrypt_stream_bvl3()` verifies each frame's GCM tag before delivering it to `on_chunk(...)`, but EOF/final-frame authenticity is only confirmed once the final frame (`is_final = 1`) succeeds. Callers writing to disk must use `decrypt_stream_to_file_atomic()`, which stages into a private temporary file and renames atomically only after full-stream authentication passes.
- **Legacy Compatibility:** `decrypt_stream_bvl3()` automatically detects and decrypts legacy `BVL2` blobs.

### 3.2 `BVTK` Encrypted Token Vault (`tokenizer.hpp`)

- `[0..3]` Magic: ASCII `BVTK` (`0x42 0x56 0x54 0x4B`)
- `[4..83]` `wrapped_dek_hex`: 40-byte RFC 3394 KMS-wrapped DEK (80 hex chars)
- `[84..]` `BVL2` AES-256-GCM envelope encrypting `token\traw_value\n` mappings.

### 3.3 128-Bit Tokenization & Collision Resolution (`tokenizer.cpp`)

- Candidate token at attempt `0`: `HMAC-SHA256(pepper, raw_value)` truncated to 128 bits, formatted as `TOK_<32-lowercase-hex>`.
- If `reverse_map_` already maps that candidate to a *different* raw value, `compute_token_unlocked()` deterministically re-hashes with domain separation `"blindvault:tok-collision:v1|" + uint64_be(attempt) + "|" + raw_value` for `attempt = 1, 2, ...` until a collision-free token is obtained.
- `tokenize_view_unlocked()` only passes through an existing token if it matches the exact 36-byte `TOK_<32-hex>` grammar **and** already exists in `reverse_map_`.

### 3.4 Quorum Approval Payload (`vault_index.cpp`)

Officers sign the canonical UTF-8 string with Ed25519:

```text
officer_id|target_token|blob_name|wrapped_dek_hex|challenge_nonce_hex|expires_utc
```

### 3.5 Hash-Chained Audit Log (`regtech_audit.log`)

Each TSV row has 6 columns: `seq\ttimestamp\taction\tdetail\tprev_mac\tentry_mac`, where `prev_mac` starts at 64 `'0'` hex characters and:

```text
entry_mac = HMAC-SHA256(audit_key, seq + "|" + timestamp + "|" + safe_action + "|" + safe_detail + "|" + prev_mac)
```

---

## 4. Constant-Time Comparisons & Memory Hygiene

- Hex MAC comparisons use `vault_crypto::constant_time_hex_equal()` backed by `CRYPTO_memcmp()`.
- `SecretKey`, `SecretBuffer`, and `SecureString` zeroize their full allocated capacity (`capacity()`, not just `size()`) with `OPENSSL_cleanse()` on destruction and move.
- Process core dumps are disabled (`RLIMIT_CORE=0` on POSIX) at startup.
