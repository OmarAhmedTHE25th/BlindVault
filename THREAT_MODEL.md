# Threat Model

This document describes the trust boundaries, adversary capabilities, security mitigations, and residual risks for **BlindVault**. See also [SCOPE.md](SCOPE.md), [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), and [SECURITY.md](SECURITY.md).

---

## 1. Trust Boundaries

1. **Offline Compliance Officers (Highest Trust):** Hold Ed25519 private keys (`*.priv`) on separate air-gapped or operator-controlled devices. Never expose private keys to the gateway host.
2. **Bank On-Premise Gateway Perimeter (Trusted):** Runs `BlindVault` for CSV ingestion, tokenization, encryption, key wrapping, quorum verification, and authorized re-hydration. Holds only officer public keys (`*.pub`), encrypted `vault_tokens.enc`, and either a PKCS#11 HSM handle or `0600` software KEK.
3. **Network & Control Plane (Untrusted):** Public internet, LANs, S3 endpoints, and `blindvault-control` signaling/relay nodes. Assumed to be observable, spoofable, and subject to active MITM.
4. **Cloud Storage Nodes (Untrusted):** Remote `ServerNode` instances and S3 shard buckets. Assumed to be fully readable and modifiable by a rogue cloud administrator or attacker.

---

## 2. Threats, Mitigations & Verification

| Threat | Adversary Capability | Mitigation | Verification |
| --- | --- | --- | --- |
| **Cloud breach / rogue cloud admin** | Full read access to remote `.enc` blobs and shards | Client-side `BVL3` AES-256-GCM encryption + 128-bit HMAC PII tokenization + `REDACTED_IP` before egress; keys never leave the bank perimeter | `VaultCrypto.*`, `VaultHardening.*` |
| **Traffic / batch-size analysis** | Observes encrypted blob sizes on cloud storage | Fixed 64 KiB (`65,536`-byte) CSPRNG-padded `BVL3` frames hide exact record counts and payload sizes | `VaultCrypto.Bvl3StreamingAndAutoLegacyBvl2Decrypt` |
| **Blob swapping, truncation, or reordering** | Replaces, drops, or reorders frames or swaps `.enc` blobs across index rows | Per-chunk deterministic nonce (`base_iv XOR uint64_be(chunk_index)`) + GCM AAD binding `(blob_name \|\| chunk_index \|\| is_final)` | `VaultCrypto.RejectsBlobNameSwapViaAad`, `VaultCrypto.Bvl3StreamingAndAutoLegacyBvl2Decrypt` |
| **Compromised gateway forging or replaying quorum approvals** | Root access to gateway host (cannot access offline `*.priv` keys) | `QuorumGate` stores only `*.pub` keys; requires 2-of-3 detached Ed25519 signatures bound to `(officer_id\|token\|blob\|wrapped_dek\|nonce\|expires_utc)` with HMAC-persisted single-use nonce consumption | `QuorumGate.ReplayAndExpiryAndTargetBinding` |
| **Index tampering or audit log deletion / injection** | Modifies `vault_index.tsv`, deletes lines in `regtech_audit.log`, or passes `\t`/`\n` in `auditor_id`/`TOK_` | Domain-separated HMAC-SHA256 on `vault_index.tsv`; hash-chained HMAC on `regtech_audit.log`; control characters rejected in `GatewayEngine` and escaped in `MetadataIndex` | `VaultHardening.EndToEndTokenSearchExactColumnMatchTamperIndexAndChainedAudit`, `VaultHardening.RejectsControlCharactersInAuditorQueryAndEscapesAuditLog` |
| **Host disk / temp-file / RAM scraping** | Reads temporary files during writes or inspects freed heap / core dumps | Atomic `open(O_CREAT\|O_EXCL\|O_NOFOLLOW, 0600)` + `fsync` + parent dir `fsync` (POSIX) and owner-only protected DACLs (Windows); RAII `SecretKey`/`SecretBuffer`/`SecureString` `OPENSSL_cleanse()` over full capacity; `RLIMIT_CORE=0`; PKCS#11 `CKA_EXTRACTABLE=FALSE` | `VaultCrypto.WriteSecretFile0600*`, `VaultCrypto.Bvl3AtomicFileDecryption*`, `Tokenizer.SecureStringCleansesPlaintextOnFlushException`, `VaultHsm.*` |
| **Malformed CSV / OOM / `TOK_` prefix spoofing** | Feeds giant quoted fields, extra/missing columns, or PII starting with `TOK_` | `CsvStreamParser` enforces `max_field_bytes`, `max_record_bytes`, `max_columns`, and strict 8-column RFC 4180 parsing; `TokenVault` validates exact `TOK_<32-hex>` format AND membership in `reverse_map_` | `Tokenizer.Rfc4180MultilineQuotedFieldsAndEscapedQuotes`, `Tokenizer.CsvStreamParserEnforcesMemoryBounds`, `Tokenizer.RejectsSpoofedAndUnknownTokPrefixBypass` |
| **Network MITM / TLS downgrade / hostname spoofing** | Active on-path attacker with rogue or CA-signed cert for another domain | P2P enforces TLS 1.3-only + SHA-256 fingerprint allowlist; S3 and `ControlClient` enforce CA verification + `ssl::host_name_verification` (RFC 2818); `BVST` UDP reflections require Ed25519 signature | `test_e2e_trust.cpp`, `scripts/e2e_test.sh`, `S3ShardBackend.TlsRejectsMismatchedServerHostnameAndAcceptsMatchingIp`, `ControlClient.TlsRejectsMismatchedServerHostname` |
| **Cloud outage, ransomware, or bit-rot** | Destroys primary `.enc` blob or 1 of 3 shard buckets | 2-of-3 XOR erasure sharding across local or 3 S3 buckets with automatic reconstruction and `SHARD_RECOVERY` audit logging | `VaultHardening.AutomaticTwoOfThreeErasureShardRecovery`, `S3ShardBackend.ParseUrlSigV4AndMockMultiBucketRecovery` |
| **Path traversal & disk exhaustion** | Sends malicious filenames (`../`, `CON.txt`) or floods receiver disk | Cross-OS strict filename/header validation (continuously fuzzed with libFuzzer) + mutex-protected `DiskBudget` (100 MiB safety margin) + `.part` staging | `test_validation.cpp`, `test_disk_budget.cpp`, `fuzz_validation` |

---

## 3. Residual Risks & Operational Assumptions

- **Live Gateway Host Compromise:** While offline quorum keys and HSM KEKs remain protected, an attacker with live root/SYSTEM access to the gateway during active ingestion or re-hydration can observe plaintext PII in process memory. Harden the gateway host OS, restrict operator accounts, and use a hardware PKCS#11 HSM in production.
- **Unauthenticated S3 HTTP URLs:** `S3MultiBucketShardBackend` supports `http://` for local MinIO testing; production deployments must use `https://` endpoints with a trusted CA bundle.
- **Global Connection Cap:** `ServerNode::MAX_CONNECTIONS` (64) is global rather than per-IP rate-limited; place exposed receivers behind a perimeter firewall or rate-limiting proxy.
