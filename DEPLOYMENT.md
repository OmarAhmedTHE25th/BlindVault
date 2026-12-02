# Deployment Guide

This guide covers deploying **BlindVault** across Linux (native or container), Windows, PKCS#11 Hardware Security Modules (HSMs), and multi-bucket S3 erasure storage.

---

## 1. Linux Deployment (Recommended for Production)

### 1.1 Build from Source (Ubuntu 24.04 LTS)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libboost-dev libboost-system-dev libssl-dev

git clone https://github.com/OmarAhmedTHE25th/BlindVault.git
cd BlindVault
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DP2P_HARDENING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

### 1.2 Container Image (GHCR / Docker)

Signed, SLSA-attested container images are published to GitHub Container Registry on tagged releases:

```bash
docker pull ghcr.io/omarahmedthe25th/blindvault:v2.2.2
docker run --rm ghcr.io/omarahmedthe25th/blindvault:v2.2.2 --help
```

Or build locally using the digest-pinned multi-stage [Dockerfile](Dockerfile):

```bash
docker build -t blindvault:local .
docker run --rm blindvault:local --help
```

### 1.3 Verifying Release Artifacts (Cosign & SHA-256)

Every tagged release (`v2.2.2+`) ships with `SHA256SUMS.txt`, Sigstore Cosign `.sigstore.json` bundles, and GitHub SLSA build provenance:

```bash
# Verify SHA-256 checksums
sha256sum -c SHA256SUMS.txt

# Verify keyless Cosign signature
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/OmarAhmedTHE25th/BlindVault/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# Verify GitHub SLSA build provenance
gh attestation verify BlindVault-Linux-x86_64.AppImage --repo OmarAhmedTHE25th/BlindVault
```

---

## 2. PKCS#11 Hardware Security Module (HSM) Setup

On Linux/POSIX, configure BlindVault to delegate Master KEK wrapping and index/audit HMACs to any PKCS#11 v2.40 HSM (SoftHSMv2, AWS CloudHSM, Thales Luna, Utimaco):

```bash
export BLINDVAULT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
export BLINDVAULT_PKCS11_PIN="<token-pin>"
```

Provision three non-extractable (`CKA_EXTRACTABLE=FALSE`) keys in the HSM token:
- `blindvault-master-kek` (`CKK_AES`, 256-bit)
- `blindvault-index-hmac` (`CKK_GENERIC_SECRET`, 256-bit)
- `blindvault-audit-hmac` (`CKK_GENERIC_SECRET`, 256-bit)

---

## 3. Compliance Officer Quorum Setup

Generate offline Ed25519 keypairs on separate officer devices and copy **only** the `*.pub` files onto the gateway host:

```bash
# Run on each officer's offline device:
BlindVault officer-keygen CBE-Officer-1 ./offline_officers
BlindVault officer-keygen CBE-Officer-2 ./offline_officers
BlindVault officer-keygen CBE-Officer-3 ./offline_officers

# Install public keys ONLY on the gateway:
mkdir -p ./bank_state/officers
cp ./offline_officers/*.pub ./bank_state/officers/
```

---

## 4. Multi-Bucket S3 2-of-3 Erasure Sharding

For local testing, start the 3-node MinIO stack via [docker-compose.vault.yml](docker-compose.vault.yml):

```bash
docker compose -f docker-compose.vault.yml up -d
```

Configure the 3 independent shard buckets (use `https://` endpoints in production):

```bash
export BLINDVAULT_SHARD0_URL=https://s3-zone-a.example.com/blindvault-shard0
export BLINDVAULT_SHARD1_URL=https://s3-zone-b.example.com/blindvault-shard1
export BLINDVAULT_SHARD2_URL=https://s3-zone-c.example.com/blindvault-shard2
export BLINDVAULT_S3_CA_FILE=/etc/ssl/certs/ca-certificates.crt
export AWS_ACCESS_KEY_ID="<access-key>"
export AWS_SECRET_ACCESS_KEY="<secret-key>"
export AWS_REGION="us-east-1"
```

---

## 5. Windows Deployment

- Download the signed `BlindVault-Windows-x64.msi` installer or portable `BlindVault-Windows-x64.zip` from [GitHub Releases](https://github.com/OmarAhmedTHE25th/BlindVault/releases).
- Secret files (`hsm_master.kek`, `vault_tokens.enc`, `vault_index.tsv`, `regtech_audit.log`, and atomic decryption staging files) are created with protected owner-only DACLs (`Current User` + `SYSTEM`, inheritance disabled).

---

## 6. Production Hardening Checklist

- Run `BlindVault` under a dedicated non-root OS account with restricted access to `<state_dir>`.
- Use a PKCS#11 HSM (`BLINDVAULT_PKCS11_MODULE`) rather than the local software KEK for production banking workloads.
- Keep `*.priv` officer keys strictly offline; never store them on the gateway host.
- Use `https://` for S3 shard buckets and `wss://` for `blindvault-control` endpoints.
- Place network-facing `ServerNode` receivers behind a firewall and per-IP rate limiter.
- Back up `<state_dir>` securely (it contains the encrypted token map, HMAC index, and hash-chained audit log).
