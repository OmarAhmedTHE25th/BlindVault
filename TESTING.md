# Testing & Verification Guide

**BlindVault** uses a multi-layered verification strategy combining GoogleTest unit/integration suites, end-to-end mutual TLS 1.3 CLI tests, AddressSanitizer + UndefinedBehaviorSanitizer, libFuzzer, SoftHSMv2 PKCS#11 tests, CodeQL SAST, and `cppcheck`.

---

## 1. Unit & Integration Test Suite (GoogleTest)

Build and run all unit tests + the Linux end-to-end TLS script:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Run GoogleTest directly with filters:

```bash
./build/unit_tests --gtest_filter="VaultCrypto.*:Tokenizer.*:VaultHardening.*:QuorumGate.*:S3ShardBackend.*:ControlClient.*"
```

### Test Files

| File | Coverage |
| --- | --- |
| `tests/test_vault_core.cpp` | `BVL3`/`BVL2` streaming AEAD, blob-swap AAD rejection, RFC 4180 CSV parser & memory bounds, 128-bit tokenization & collision resolution, `TOK_` prefix spoofing, `SecureString` exception-safe & full-capacity zeroization, atomic `0600` POSIX / Windows DACL file I/O & syscall fault injection, Ed25519 quorum replay/expiry/target binding, crash-safe KEK rotation, 2-of-3 S3 shard recovery, TLS hostname verification (S3 & `ControlClient`), audit log control-character rejection & escaping, and PKCS#11 SoftHSMv2 round-trip. |
| `tests/test_e2e_trust.cpp` | Live mTLS 1.3 peer handshakes, trust add/revoke, unknown peer rejection. |
| `tests/test_tls_trust.cpp` | `judge_peer` trust-store and OpenSSL X.509 error handling. |
| `tests/test_trust_store.cpp` | Allowlist persistence, duplicate/invalid fingerprint checks, peer removal. |
| `tests/test_identity.cpp` | EC P-256 key generation, certificate fingerprinting, passphrase-protected keys. |
| `tests/test_validation.cpp` | Cross-OS filename sanitization, reserved Windows names, path traversal, header bounds. |
| `tests/test_protocol.cpp` | Wire header serialization/deserialization and malformed frame rejection. |
| `tests/test_disk_budget.cpp` | Concurrent disk space reservation and 100 MiB safety margin enforcement. |
| `tests/test_hashing.cpp` | Streaming SHA-256 verification. |

---

## 2. End-to-End CLI Test Harness

Tests four isolated node identities over live localhost mTLS 1.3 transfers, duplicate/reserved filename rejection, dynamic trust revocation, TLS 1.2 refusal, hash mismatch cleanup, and connection limits:

```bash
bash scripts/e2e_test.sh ./build/BlindVault
```

---

## 3. Memory & Undefined Behavior Sanitizers (ASan + UBSan)

```bash
cmake -S . -B build-san -G Ninja -DCMAKE_BUILD_TYPE=Debug -DP2P_SANITIZE=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
```

---

## 4. Fuzz Testing (libFuzzer, Clang)

Continuously fuzzes wire header parsing and filename validation:

```bash
cmake -S . -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DP2P_BUILD_TESTS=OFF -DP2P_BUILD_FUZZERS=ON
cmake --build build-fuzz --target fuzz_validation
mkdir -p corpus-work fuzz-artifacts
./build-fuzz/fuzz_validation corpus-work fuzz/seeds -max_total_time=60 -artifact_prefix=fuzz-artifacts/
```

---

## 5. PKCS#11 Hardware HSM Test (SoftHSMv2)

```bash
sudo apt-get install -y softhsm2 opensc
mkdir -p /tmp/softhsm2/tokens
printf "directories.tokendir = /tmp/softhsm2/tokens\nobjectstore.backend = file\nlog.level = INFO\n" > /tmp/softhsm2/softhsm2.conf
export SOFTHSM2_CONF=/tmp/softhsm2/softhsm2.conf
softhsm2-util --init-token --slot 0 --label "BlindVault-HSM" --so-pin 1234 --pin 1234
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 --token-label "BlindVault-HSM" --keygen --key-type aes:32 --label "blindvault-master-kek" --id 01
dd if=/dev/urandom bs=32 count=1 2>/dev/null | pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 --token-label "BlindVault-HSM" --write-object /dev/stdin --type secrkey --key-type generic:32 --label "blindvault-index-hmac" --id 02
dd if=/dev/urandom bs=32 count=1 2>/dev/null | pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 --token-label "BlindVault-HSM" --write-object /dev/stdin --type secrkey --key-type generic:32 --label "blindvault-audit-hmac" --id 03

BLINDVAULT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so BLINDVAULT_PKCS11_PIN=1234 \
  ./build/unit_tests --gtest_filter="*Vault*"
```

---

## 6. Static Analysis (`cppcheck` & CodeQL)

```bash
cppcheck \
  --enable=warning \
  --std=c++20 \
  -DOPENSSL_VERSION_NUMBER=0x30000000L \
  --suppress=missingIncludeSystem \
  --inline-suppr \
  --error-exitcode=1 \
  -I include/vault -I include/security \
  -I include/transport/common -I include/transport/client \
  -I include/transport/server -I include/transport/control \
  src/ include/
```

GitHub Actions automatically runs GCC, Clang, ASan/UBSan, 60-second libFuzzer, SoftHSMv2 PKCS#11, `cppcheck`, CodeQL (`security-extended,security-and-quality`), and OpenSSF Scorecard on pull requests and `main`.
