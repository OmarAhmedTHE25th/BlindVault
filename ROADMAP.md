# Security & Engineering Roadmap

This roadmap tracks prioritized security hardening, protocol improvements, and engineering work for **BlindVault**. Items are ordered by security impact and grouped into **Fix First (P0)**, **Medium Priority (P1)**, and **Small Stuff & Polish (P2)**.

---

## P0 — Fix First

- [ ] **Authenticate the Compliance Officer Public Key Roster (`vault_index.cpp`, `vault_gateway.cpp`)**
  - **Issue:** Officer public keys are currently loaded as unauthenticated `*.pub` files in `<state_dir>/officers/` with the filename as officer ID. Anyone with write access to the gateway host can drop in two attacker-generated `.pub` files and self-approve quorum releases, contradicting the threat model claim that a compromised gateway cannot forge quorum.
  - **Plan:** Pin the authorized officer roster via an HSM-stored or offline root-key-signed manifest (including roster fingerprint in `regtech_audit.log` and `vault_index.tsv`), or explicitly qualify the gateway-compromise claim in [THREAT_MODEL.md](THREAT_MODEL.md) until roster pinning ships.

- [ ] **Detect Rollback & Audit Log Truncation (`vault_index.cpp`, `kms_provider.cpp`)**
  - **Issue:** The index HMAC and audit hash chain detect in-place edits, but nothing anchors the latest state version. An attacker can restore an older `vault_index.tsv` with its valid MAC (un-consuming challenge nonces and re-opening replays) or truncate trailing lines from `regtech_audit.log` while keeping a valid chain.
  - **Plan:** Add a monotonic generation counter inside the authenticated index MAC and anchor the latest generation / audit chain tip externally (TPM/HSM monotonic counter or append-only / write-once remote storage).

- [ ] **Add Inter-Process Exclusive Locking on State Directory (`vault_gateway.cpp`, `vault_index.cpp`)**
  - **Issue:** In-process `std::mutex` does not synchronize multiple concurrent gateway processes. Two processes hold separate in-memory index copies, allowing one to consume a challenge nonce while the other still sees it as fresh, and last-writer-wins writes can corrupt audit sequence numbers.
  - **Plan:** Acquire an exclusive OS file lock (`flock` / `fcntl` on POSIX, `LockFileEx` on Windows) on `<state_dir>/.blindvault.lock` for the lifetime of `GatewayEngine` and refuse to start if another process holds the lock.

- [ ] **Strengthen the Signed Quorum Release Payload (`vault_index.cpp`)**
  - **Issue:** `build_release_payload()` currently joins fields with `|` without a domain-separation prefix, length prefixing, or binding to the requesting `auditor_id` / purpose.
  - **Plan:** Version the signing payload with a fixed domain-separation prefix (e.g., `blindvault:quorum-release:v2`), unambiguous length-prefixed fields, and explicit `auditor_id` (and optional audit reason/purpose) binding.

---

## P1 — Medium Priority

- [ ] **Eliminate Plaintext Key Buffers & Lock Key Memory (`kms_provider.cpp`, `at_rest_crypto.cpp`)**
  - **Issue:** When loading the KEK, intermediate hex strings and decoded `std::vector<uint8_t>` buffers are not wiped; the tokenizer pepper is returned by value; key memory is not locked (`mlock` / `VirtualLock`) against swapping to disk.
  - **Plan:** Route all KEK/pepper loading through RAII `SecretKey` / `SecureString` / `SecretBuffer` with guaranteed `OPENSSL_cleanse()` and lock secret key pages in RAM via `mlock()` (POSIX) / `VirtualLock()` (Windows) with graceful fallback when `RLIMIT_MEMLOCK` is restricted.

- [ ] **Verify KEK File Permissions on Load (`kms_provider.cpp`)**
  - **Issue:** `hsm_master.kek` is created with `0600` (POSIX) / owner-only DACL (Windows), but if permissions are later loosened, `LocalSoftwareKmsProvider` loads it silently.
  - **Plan:** Inspect file mode (`stat()` ensuring `(mode & 0077) == 0` on POSIX) and owner-only DACL on Windows before loading; refuse to start (or require an explicit override flag with loud warning) on permissive files.

- [ ] **Avoid Passing PKCS#11 PIN via Environment Variable (`kms_provider.cpp`, `src/main.cpp`)**
  - **Issue:** `BLINDVAULT_PKCS11_PIN` in the environment is readable via `/proc/<pid>/environ` and inherited by child processes.
  - **Plan:** Support interactive TTY prompt, reading from a dedicated file descriptor (`--pkcs11-pin-fd`) or `0600` PIN file, and PKCS#11 protected authentication path (hardware PIN pad), deprecating the env var for production use.

- [ ] **Encrypt Officer Private Keys at Rest (`vault_index.cpp`, `src/main.cpp`)**
  - **Issue:** `officer-keygen` writes unencrypted Ed25519 PEM private keys and `sign_blob_release_offline()` loads them with an empty passphrase.
  - **Plan:** Support passphrase-encrypted PKCS#8 PEM (`EVP_aes_256_cbc()` / `scrypt`) with interactive prompt in `officer-keygen` / `officer-sign`, plus optional hardware token / YubiKey PIV / PKCS#11 officer signing.

- [ ] **Fix Receiver `.part` File Race & Overwrite Semantics (`server_session.cpp`)**
  - **Issue:** Receiver checks existence before opening `.part` with a standard stream, allowing two concurrent uploads of the same filename to interleave and potentially following a planted symlink; final rename can also overwrite an existing destination.
  - **Plan:** Create `.part` files exclusively with `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` (`0600`) on POSIX and `CREATE_NEW` on Windows, and enforce no-clobber semantics (`renameat2(..., RENAME_NOREPLACE)` / `link`+`unlink` or Windows `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`) on final commit.

- [ ] **Add Overall Transfer Deadline / Minimum Throughput Guard (`server_session.cpp`, `server_node.cpp`)**
  - **Issue:** Only an idle timeout is enforced; a slow-loris peer trickling 1 byte per timeout window can occupy one of the 64 global connection slots indefinitely.
  - **Plan:** Enforce a configurable overall transfer deadline and/or minimum sustained throughput threshold alongside the idle timeout.

- [ ] **Audit & Harden KEK Rotation Atomicity (`kms_provider.cpp`, `vault_gateway.cpp`)**
  - **Issue:** `rotate_master_kek()` writes the new KEK file and swaps derived keys in `kms_provider` while DEK re-wrapping and token vault re-encryption occur across separate steps.
  - **Plan:** Audit every crash point during rotation and ensure the old KEK remains durably accessible (e.g., versioned KEK staging + atomic pointer swap) until all DEKs, `vault_tokens.enc`, `vault_index.tsv`, and `regtech_audit.log` are fully committed and `fsync`ed.

---

## P2 — Small Stuff & Polish

- [ ] **Migrate Subkey Derivation to HKDF (`kms_provider.cpp`)**
  - Replace single-step HMAC-over-label subkey derivation with standard **HKDF-SHA256** (`EVP_PKEY_HKDF`, RFC 5869).

- [ ] **Eliminate Challenge Denial Oracle (`vault_gateway.cpp`)**
  - Log the exact denial reason (`consumed` vs. `unknown` vs. `expired`) to the internal audit log, but return a generic `CHALLENGE_INVALID` denial message to external callers.

- [ ] **Expand libFuzzer Coverage (`fuzz/`, `CMakeLists.txt`, `.github/workflows/ci.yml`)**
  - Add dedicated fuzz targets for `CsvStreamParser`, `BVL3`/`BVL2` stream decryption, `MetadataIndex` / `regtech_audit.log` loaders, and the wire protocol header parser (in addition to `fuzz_validation`).

- [ ] **Confirm Explicit PIE Build Flags (`CMakeLists.txt`)**
  - Verify `BlindVault` and `BlindVault_GUI` executables are linked as position-independent executables (`-fPIE` / `-pie` via `CMAKE_POSITION_INDEPENDENT_CODE` + `CheckPIESupported` on Linux) and assert PIE in CI (`checksec` / `readelf -h`).

- [ ] **Document Deterministic Token Frequency Leakage as Residual Risk (`THREAT_MODEL.md`, `CRYPTOGRAPHY.md`)**
  - Explicitly document that deterministic 128-bit tokens (required for exact-match encrypted search) preserve equality/frequency patterns across batches if an adversary inspects decrypted tokenized streams or token-to-blob index cardinalities.

- [ ] **Keep Fixed-Seed RNG Strictly Scoped to Synthetic Demo Generator (`vault_gateway.cpp`)**
  - Retain a clear comment/guard ensuring the fixed-seed PRNG in `generate_synthetic_cbe_batch()` is never reused in cryptographic, challenge, or test-key paths (all security randomness must use `RAND_bytes()`).
