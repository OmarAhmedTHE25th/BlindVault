# Support

Thank you for using **BlindVault**! This guide explains how to get help, report bugs, request features, and report security issues.

---

## Where to Get Help

| Topic | Channel |
| --- | --- |
| **Security vulnerabilities** | **Private only:** [GitHub Security Advisories](https://github.com/OmarAhmedTHE25th/BlindVault/security/advisories/new) — see [SECURITY.md](SECURITY.md) |
| **Bug reports** | [GitHub Issues (Bug Report template)](https://github.com/OmarAhmedTHE25th/BlindVault/issues/new?template=bug_report.yml) |
| **Feature requests & enhancements** | [GitHub Issues (Feature Request template)](https://github.com/OmarAhmedTHE25th/BlindVault/issues/new?template=feature_request.yml) |
| **Architecture & design questions** | Read [ARCHITECTURE.md](ARCHITECTURE.md), [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), [PROJECT_GUIDE.md](PROJECT_GUIDE.md), and [README.md](README.md) first; open a GitHub Issue if still unclear. |
| **Deployment & HSM setup** | See [DEPLOYMENT.md](DEPLOYMENT.md) |
| **Companion control plane (`blindvault-control`)** | Open issues at <https://github.com/OmarAhmedTHE25th/BlindVault-Control/issues> |

---

## What to Include in a Support Request

To help maintainers diagnose your issue quickly, please include:

1. **BlindVault version or commit hash** (`BlindVault --version` or `git rev-parse --short HEAD`).
2. **Operating system and compiler** (e.g., Ubuntu 24.04 LTS / GCC 13, Windows 11 / MSVC 2022).
3. **Dependency versions** (OpenSSL 3.x, Boost, Qt 6 if using `BlindVault_GUI`, PKCS#11 HSM module if applicable).
4. **Minimal reproduction steps** and exact sanitized error messages. **Never paste private keys, passphrases, real customer PII, or production credentials into public issues.**

---

## Support Policy

- BlindVault is maintained on a best-effort basis under the [MIT License](LICENSE).
- Active support and security patches target the latest `main` branch and current `2.2.x` release series (see [SECURITY.md](SECURITY.md)).
- Security reports receive acknowledgement within **48 hours** and initial triage within **7 days**.
