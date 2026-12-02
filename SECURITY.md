# Security Policy

## Supported Versions

Security fixes and cryptographic hardening updates are actively maintained on the latest `main` branch and latest minor release series:

| Version | Supported |
| ------- | --------- |
| `2.2.x` / `main` | Yes |
| `< 2.2.0` | No — please upgrade to the latest release |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

To report a vulnerability privately:

1. Use **GitHub Security Advisories (Private Vulnerability Reporting)**:
   <https://github.com/OmarAhmedTHE25th/BlindVault/security/advisories/new>
2. Include as much of the following as possible:
   - Affected component(s) and file paths (e.g., `at_rest_crypto`, `tokenizer`, `vault_index`, `s3_shard_backend`, `control_client`, `server_node`)
   - Exact version or commit hash
   - Clear reproduction steps, proof-of-concept input, or failing unit test
   - Expected vs. actual security impact

## Response & Disclosure Timeline

- **Acknowledgement:** Within **48 hours** of receiving a private report.
- **Initial Triage & Severity Assessment:** Within **7 days**.
- **Remediation:** Critical and high-severity vulnerabilities are prioritized for immediate patching on a private fix branch, accompanied by regression tests and sanitizer/fuzz verification.
- **Coordinated Disclosure:** Once a fix is released, we will publish a GitHub Security Advisory (requesting a CVE where appropriate) and credit the reporter unless anonymity is requested.

## Security Architecture & Verification

For detailed in-scope components, supported platforms, and explicit non-goals, see [SCOPE.md](SCOPE.md).

BlindVault enforces defense-in-depth controls aligned with OpenSSF Best Practices:

- **Transport Security:** Mutual TLS 1.3 only (TLS 1.2 refused) with SHA-256 certificate fingerprint allowlisting for P2P transfers, and strict CA + RFC 2818 hostname verification (`ssl::host_name_verification`) for HTTPS S3 shards and WSS/HTTPS `blindvault-control` connections.
- **At-Rest Cryptography:** Chunked streaming AES-256-GCM (`BVL3`) with 64 KiB fixed frames, per-chunk AAD binding, RFC 3394 DEK wrapping (`CKM_AES_KEY_WRAP` / `EVP_aes_256_wrap`), and PKCS#11 HSM (`CKA_EXTRACTABLE=FALSE`) support.
- **Memory & File Hardening:** RAII `SecretKey` / `SecretBuffer` / `SecureString` zeroization via `OPENSSL_cleanse()`, `RLIMIT_CORE=0`, atomic `0600` POSIX creation (`O_CREAT | O_EXCL | O_NOFOLLOW`), and owner-only protected Windows DACLs.
- **Continuous Verification:** GCC/Clang CI, AddressSanitizer + UndefinedBehaviorSanitizer (`P2P_SANITIZE=ON`), libFuzzer (`fuzz_validation`), SoftHSMv2 PKCS#11 integration tests, CodeQL SAST, `cppcheck`, and OpenSSF Scorecard.
