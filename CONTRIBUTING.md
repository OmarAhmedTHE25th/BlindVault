# Contributing to BlindVault

Thank you for your interest in contributing to **BlindVault**! We welcome bug reports, security hardening improvements, test coverage, documentation updates, and feature proposals.

## Code of Conduct

All contributors and participants are expected to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Security Vulnerabilities

Do **not** open a public issue or pull request for security vulnerabilities. Follow our private disclosure process in [SECURITY.md](SECURITY.md).

## Development Setup

### Prerequisites (Ubuntu 24.04 / Debian / WSL2)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libboost-dev libboost-system-dev libssl-dev
```

### Build & Run Tests

```bash
# Standard Release build + unit & end-to-end tests
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# AddressSanitizer + UndefinedBehaviorSanitizer build
cmake -S . -B build-san -G Ninja -DCMAKE_BUILD_TYPE=Debug -DP2P_SANITIZE=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
```

### Fuzzing (Clang)

```bash
cmake -S . -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DP2P_BUILD_TESTS=OFF -DP2P_BUILD_FUZZERS=ON
cmake --build build-fuzz --target fuzz_validation
mkdir -p corpus-work
./build-fuzz/fuzz_validation corpus-work fuzz/seeds -max_total_time=60
```

## Contribution Standards

- **C++20 & Clean Warnings:** Code must compile cleanly with GCC and Clang (`-Wall -Wextra -Wformat -Wformat-security`) and MSVC (`/W4`).
- **Tests Required:** Every bug fix or new feature should include unit or integration tests in `tests/`. Security fixes must include regression tests that fail before the fix and pass after.
- **No Secrets or Private Keys:** Never commit real keys, certificates, credentials, or `.env` files. All test keys/certificates must be generated ephemerally in temporary directories.
- **Cryptographic & I/O Safety:**
  - Use RAII `SecretKey`, `SecretBuffer`, or `SecureString` for plaintext secrets and PII buffers.
  - Use `vault_crypto::write_secret_file_0600()` or `decrypt_stream_to_file_atomic()` for sensitive files on disk.
  - Validate and sanitize all untrusted inputs (network headers, filenames, CSV records, audit log fields, and TLS server hostnames).
- **Pull Request Workflow:**
  1. Fork the repository and create a descriptive branch from `main` (e.g., `fix/...`, `feat/...`, `docs/...`).
  2. Keep commits focused and atomic with clear commit messages.
  3. Open a pull request against `main` using the PR template and ensure all CI checks (GCC, Clang, ASan/UBSan, Fuzz, SoftHSMv2, CodeQL, `cppcheck`) pass.

## License

By contributing to BlindVault, you agree that your contributions will be licensed under the [MIT License](LICENSE).
