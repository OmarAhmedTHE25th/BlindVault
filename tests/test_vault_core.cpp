/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: tests/test_vault_core.cpp
    Purpose: Comprehensive unit and integration tests for at-rest crypto (BVL2/BVL3),
             PII tokenization, RFC 4180 CSV streaming, 2-of-3 erasure coding, Ed25519
             quorum release, KEK rotation, atomic 0600 I/O, S3 sharding, and TLS/control-plane security.
*/
#include <gtest/gtest.h>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include "at_rest_crypto.hpp"
#include "control_client.hpp"
#include "s3_shard_backend.hpp"
#include "tokenizer.hpp"
#include "vault_gateway.hpp"

namespace {

//! Scoped temporary directory that creates a unique workspace and removes it on destruction.
class TempDir {
public:
    TempDir() {
        std::random_device rd;
        path_ = std::filesystem::temp_directory_path() /
                ("blindvault_test_" + std::to_string(rd()) + std::to_string(rd()));
        std::filesystem::create_directories(path_);
    };
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    //! Return the root path of the temporary directory.
    [[nodiscard]] std::filesystem::path path() const { return path_; }
    //! Return the path of a named file inside the temporary directory.
    [[nodiscard]] std::filesystem::path file(const std::string& name) const { return path_ / name; }
private:
    std::filesystem::path path_; //!< Root path of the temporary test workspace.
};

/*!
    Mock KeyManagementProvider simulating a hardware HSM whose master KEK
    cannot be rotated in-application. Records whether rotate_master_kek was
    unexpectedly invoked so tests can assert fail-fast behavior prior to any
    blob or index mutation.
*/
class NonRotatableKmsProvider final : public vault_kms::KeyManagementProvider {
public:
    NonRotatableKmsProvider()
        : master_(vault_crypto::generate_key()) {}

    [[nodiscard]] std::string wrap_dek_hex(const vault_crypto::SecretKey& dek) const override {
        return vault_crypto::wrap_dek_hex(dek, master_);
    }

    [[nodiscard]] vault_crypto::SecretKey unwrap_dek_hex(const std::string& wrapped_hex) const override {
        return vault_crypto::unwrap_dek_hex(wrapped_hex, master_);
    }

    [[nodiscard]] std::string hmac_index_hex(std::string_view body) const override {
        return vault_crypto::hmac_sha256_hex(master_.data(), vault_crypto::SecretKey::size(), body);
    }

    [[nodiscard]] std::string hmac_audit_hex(std::string_view body) const override {
        return vault_crypto::hmac_sha256_hex(master_.data(), vault_crypto::SecretKey::size(), body);
    }

    [[nodiscard]] std::array<uint8_t, 32> derive_tokenizer_pepper() const override {
        return vault_crypto::derive_subkey(master_, "test:pepper:v1").bytes;
    }

    [[nodiscard]] bool can_rotate_master_kek_in_app() const override {
        return false;
    }

    void rotate_master_kek(const vault_crypto::SecretKey&) override {
        rotate_called_ = true;
        throw std::runtime_error("unexpected HSM rotation call");
    }

    [[nodiscard]] std::string backend_description() const override {
        return "Test-NonRotatable-HSM";
    }

    mutable bool rotate_called_ = false; //!< Tracks whether rotate_master_kek() was invoked.

private:
    vault_crypto::SecretKey master_;     //!< Ephemeral in-memory master KEK for test wrapping/HMACs.
};

//! Generate three offline Ed25519 officer keypairs, installing only public keys on the gateway.
// Helper: generates 3 offline officer Ed25519 keypairs and installs ONLY *.pub on the Gateway
void setup_offline_officers(const std::filesystem::path& offline_priv_dir,
                            const std::filesystem::path& gateway_pub_dir) {
    std::filesystem::create_directories(offline_priv_dir);
    std::filesystem::create_directories(gateway_pub_dir);
    for (const std::string& id : {"CBE-Officer-1", "CBE-Officer-2", "CBE-Officer-3"}) {
        vault_index::generate_officer_ed25519_keypair(
            offline_priv_dir / (id + ".priv"),
            gateway_pub_dir  / (id + ".pub"));
    }
}

//! Produce an offline Ed25519 OfficerApproval signature bound to the target token, blob, nonce, and expiry.
vault_index::OfficerApproval sign_offline(const std::filesystem::path& offline_priv_dir,
                                          const std::string& officer_id,
                                          const std::string& target_token,
                                          const vault_index::BlobEntry& blob,
                                          const std::string& challenge_nonce_hex,
                                          const std::string& expires_utc) {
    return vault_index::OfficerApproval{
        officer_id,
        vault_index::sign_blob_release_offline(
            offline_priv_dir / (officer_id + ".priv"),
            officer_id,
            target_token,
            blob.blob_name,
            blob.wrapped_dek_hex,
            challenge_nonce_hex,
            expires_utc)
    };
}

//! RAII guard that temporarily unsets BLINDVAULT_PKCS11_MODULE so tests run in software KMS mode.
class ScopedSoftwareKmsMode {
public:
    ScopedSoftwareKmsMode() {
#ifndef _WIN32
        if (const char* v = std::getenv("BLINDVAULT_PKCS11_MODULE"); v && *v) {
            saved_ = v;
            ::unsetenv("BLINDVAULT_PKCS11_MODULE");
        }
#endif
    }
    ~ScopedSoftwareKmsMode() {
#ifndef _WIN32
        if (!saved_.empty()) {
            ::setenv("BLINDVAULT_PKCS11_MODULE", saved_.c_str(), 1);
        }
#endif
    }

private:
    std::string saved_; //!< Saved BLINDVAULT_PKCS11_MODULE value restored on destruction.
};

} // namespace

//
// AES-256-GCM At-Rest Crypto (v2 BVL2 Envelope)
//

//! Verify AES-256-GCM BVL2 envelope encryption, magic header, and traffic-padded round-trip decryption.
TEST(VaultCrypto, RoundTripEncryptAndDecrypt) {
    const auto key = vault_crypto::generate_key();
    const std::string secret_csv = "TXN1001,2026-11-17T10:00:00Z,TOK_1234567890abcdef,5000.00,InstaPay\n";

    const auto envelope = vault_crypto::encrypt_envelope(secret_csv, key, /*pad_traffic=*/true);
    ASSERT_GT(envelope.size(), vault_crypto::HEADER_LEN);
    EXPECT_EQ(envelope[0], 'B');
    EXPECT_EQ(envelope[1], 'V');
    EXPECT_EQ(envelope[2], 'L');
    EXPECT_EQ(envelope[3], '2');

    const auto decrypted = vault_crypto::decrypt_envelope(
        envelope.data(), envelope.size(), key, /*unpad_traffic=*/true);
    EXPECT_EQ(decrypted.as_string(), secret_csv);
}

//! Verify that swapping blob names between envelopes fails GCM AAD authentication.
TEST(VaultCrypto, RejectsBlobNameSwapViaAad) {
    const auto key = vault_crypto::generate_key();
    const std::string plaintext = "blob-a-record";
    const auto blob_a = vault_crypto::encrypt_envelope(
        plaintext, key, /*pad_traffic=*/true, "vault_batch_a.enc");
    const auto blob_b = vault_crypto::encrypt_envelope(
        plaintext, key, /*pad_traffic=*/true, "vault_batch_b.enc");

    EXPECT_NO_THROW(vault_crypto::decrypt_envelope(
        blob_a.data(), blob_a.size(), key, true, "vault_batch_a.enc"));
    EXPECT_THROW(vault_crypto::decrypt_envelope(
        blob_a.data(), blob_a.size(), key, true, "vault_batch_b.enc"),
        std::runtime_error);
    EXPECT_THROW(vault_crypto::decrypt_envelope(
        blob_b.data(), blob_b.size(), key, true, "vault_batch_a.enc"),
        std::runtime_error);
}

//! Verify that 32-byte SecretKey hex encoding and decoding round-trip losslessly.
TEST(VaultCrypto, KeyHexRoundTrip) {
    const auto key = vault_crypto::generate_key();
    const std::string hex = vault_crypto::bytes_to_hex(key.data(), vault_crypto::SecretKey::size());
    EXPECT_EQ(hex.size(), 64u);

    const auto raw = vault_crypto::hex_to_bytes(hex);
    ASSERT_EQ(raw.size(), vault_crypto::KEY_LEN);
    vault_crypto::SecretKey restored;
    std::memcpy(restored.data(), raw.data(), vault_crypto::KEY_LEN);
    EXPECT_EQ(restored, key);
}

//! Verify that decryption throws on wrong key or flipped ciphertext/tag bits.
TEST(VaultCrypto, DetectsTamperedCiphertextOrWrongKey) {
    const auto key = vault_crypto::generate_key();
    const auto wrong_key = vault_crypto::generate_key();
    auto envelope = vault_crypto::encrypt_envelope("sensitive banking ledger", key, /*pad_traffic=*/true);

    EXPECT_THROW(vault_crypto::decrypt_envelope(envelope.data(), envelope.size(), wrong_key, true), std::runtime_error);

    envelope.back() ^= 0x01;
    EXPECT_THROW(vault_crypto::decrypt_envelope(envelope.data(), envelope.size(), key, true), std::runtime_error);
}

//
// PII & IP Tokenizer
//

//! Verify deterministic 128-bit tokenization, IP redaction, and full record rehydration.
TEST(Tokenizer, DeterministicTokensAndIpMasking) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("test.kek"));
    std::array<uint8_t, 32> fixed_pepper{};
    fixed_pepper.fill(0x42);

    vault_token::TokenVault vault(dir.file("tokens.tsv"), kms, fixed_pepper);

    const std::string t1 = vault.tokenize("30108110101000");
    const std::string t2 = vault.tokenize("30108110101000");
    const std::string t3 = vault.tokenize("29901010102222");

    EXPECT_EQ(t1, t2);
    EXPECT_NE(t1, t3);
    EXPECT_EQ(t1.rfind("TOK_", 0), 0u);
    EXPECT_EQ(t1.size(), vault_token::TOKEN_TOTAL_LEN);
    EXPECT_EQ(t1.size(), 36u);
    for (std::size_t i = 4; i < t1.size(); ++i) {
        const char ch = t1[i];
        EXPECT_TRUE((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
    }
    EXPECT_EQ(vault.detokenize(t1), "30108110101000");

    vault_token::TransactionRecord raw{
        "TXN99", "2026-11-17T12:00:00Z", "Ahmed Hassan",
        "30108110101000", "EG380019000500000000263181000",
        "41.234.12.88", "1250.00", "Fawry-BillPay"
    };

    vault_token::SanitizeStats stats{};
    const auto clean = vault.sanitize_record(raw, &stats);
    EXPECT_EQ(clean.source_ip, "REDACTED_IP");
    EXPECT_NE(clean.customer_name, "Ahmed Hassan");
    EXPECT_NE(clean.national_id, "30108110101000");
    EXPECT_NE(clean.iban, "EG380019000500000000263181000");
    EXPECT_EQ(stats.records_processed, 1u);
    EXPECT_EQ(stats.pii_fields_tokenized, 3u);
    EXPECT_EQ(stats.ips_masked, 1u);

    const auto restored = vault.rehydrate_record(clean);
    EXPECT_EQ(restored.customer_name, "Ahmed Hassan");
    EXPECT_EQ(restored.national_id, "30108110101000");
    EXPECT_EQ(restored.iban, "EG380019000500000000263181000");
}

//! Verify that flushed token mappings persist and detokenize cleanly across TokenVault reloads.
TEST(Tokenizer, PersistsAcrossReloads) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("test.kek"));
    std::array<uint8_t, 32> fixed_pepper{};
    fixed_pepper.fill(0x11);

    std::string tok;
    {
        vault_token::TokenVault v1(dir.file("tokens.tsv"), kms, fixed_pepper);
        tok = v1.tokenize("Mona El-Sayed");
        v1.flush();
    }
    {
        vault_token::TokenVault v2(dir.file("tokens.tsv"), kms, fixed_pepper);
        EXPECT_EQ(v2.detokenize(tok), "Mona El-Sayed");
    }
}

//
// Hardened Vault Features (RFC 3394, 64 KiB Pad, 2-of-3 Erasure, Ed25519 Quorum)
//

//! Verify RFC 3394 AES-KW DEK wrapping/unwrapping and 64 KiB traffic-analysis bucket padding.
TEST(VaultHardening, Rfc3394KeyWrapAnd64KiBTrafficPadding) {
    const auto kek = vault_crypto::generate_key();
    const auto dek = vault_crypto::generate_key();

    const std::string wrapped_hex = vault_crypto::wrap_dek_hex(dek, kek);
    EXPECT_EQ(wrapped_hex.size(), 80u);

    const auto unwrapped = vault_crypto::unwrap_dek_hex(wrapped_hex, kek);
    EXPECT_EQ(unwrapped, dek);

    const auto wrong_kek = vault_crypto::generate_key();
    EXPECT_THROW(vault_crypto::unwrap_dek_hex(wrapped_hex, wrong_kek), std::runtime_error);

    const std::string tiny_csv = "TXN1,2026-11-18T01:00:00Z,TOK_1111222233334444,500.00,Fawry\n";
    const auto env = vault_crypto::encrypt_envelope(tiny_csv, dek, /*pad_traffic=*/true);
    EXPECT_EQ(env.size(), vault_crypto::HEADER_LEN + vault_crypto::BUCKET_ALIGN);

    const auto dec = vault_crypto::decrypt_envelope(env.data(), env.size(), unwrapped, /*unpad_traffic=*/true);
    EXPECT_EQ(dec.as_string(), tiny_csv);
}

//! Verify that 2-of-3 XOR erasure coding reconstructs and decrypts an envelope after losing one shard.
TEST(VaultHardening, TwoOfThreeErasureCodingSurvivesCloudNodeLoss) {
    const auto dek = vault_crypto::generate_key();
    const std::string payload = "CRITICAL_CBE_LEDGER_BATCH_2026";
    const auto env = vault_crypto::encrypt_envelope(payload, dek, /*pad_traffic=*/true);

    const auto shards = vault_crypto::erasure_split_2of3(env);
    const auto reconstructed = vault_crypto::erasure_reconstruct_2of3(shards[0], {}, shards[2], env.size());
    EXPECT_EQ(reconstructed, env);

    const auto dec = vault_crypto::decrypt_envelope(reconstructed.data(), reconstructed.size(), dek, /*unpad_traffic=*/true);
    EXPECT_EQ(dec.as_string(), payload);
}

//! Verify end-to-end 2-of-3 Ed25519 quorum enforcement, exact column matching, replay rejection, and HMAC tamper detection.
TEST(VaultHardening, EndToEndTokenSearchExactColumnMatchTamperIndexAndChainedAudit) {
    TempDir dir;
    const auto cloud_bucket     = dir.file("cloud_bucket");
    const auto state_dir        = dir.file("bank_state");
    const auto offline_priv_dir = dir.file("offline_officers");
    std::filesystem::create_directories(cloud_bucket);

    // Install ONLY officer Ed25519 public keys (*.pub) in bank_state/officers
    setup_offline_officers(offline_priv_dir, state_dir / "officers");
    EXPECT_FALSE(std::filesystem::exists(state_dir / "officers" / "CBE-Officer-1.priv"));

    vault_gateway::GatewayEngine gateway(state_dir, /*quorum_threshold=*/2);

    const auto custom_csv = dir.file("custom_tx.csv");
    {
        std::ofstream out(custom_csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n";
        out << "TXN1,2026-11-18T02:00:00Z,Ahmed Hassan,30108110101000,EG380019000500000000263181000,41.10.20.30,500.00,Carrefour\n";
        out << "TXN2,2026-11-18T02:01:00Z,Mona El-Sayed,29901010102222,EG380019000500000000263181001,41.10.20.31,900.00,Ahmed-Electronics\n";
    }

    const auto artifact = gateway.prepare_encrypted_offload(custom_csv);
    std::filesystem::copy_file(artifact.encrypted_file_path, cloud_bucket / artifact.blob_name);

    const auto challenge = gateway.prepare_release_challenge("Ahmed Hassan");
    ASSERT_EQ(challenge.candidate_blobs.size(), 1u);
    const auto& target_blob = challenge.candidate_blobs[0];

    // 1. Solo officer Ed25519 signature must be DENIED
    const auto solo_sig = sign_offline(
        offline_priv_dir, "CBE-Officer-1", challenge.target_token, target_blob,
        challenge.challenge_nonce_hex, challenge.expires_utc);
    const auto denied = gateway.auditor_query(
        "Ahmed Hassan", cloud_bucket, {solo_sig},
        challenge.challenge_nonce_hex, challenge.expires_utc, "Solo-Auditor");
    EXPECT_FALSE(denied.authorized);

    // 2. Duplicate signature from same officer twice must be DENIED
    const auto dup_denied = gateway.auditor_query(
        "Ahmed Hassan", cloud_bucket, {solo_sig, solo_sig},
        challenge.challenge_nonce_hex, challenge.expires_utc, "Dup-Auditor");
    EXPECT_FALSE(dup_denied.authorized);

    // 3. Forged / corrupted Ed25519 signature must be DENIED
    auto forged_sig = sign_offline(
        offline_priv_dir, "CBE-Officer-2", challenge.target_token, target_blob,
        challenge.challenge_nonce_hex, challenge.expires_utc);
    forged_sig.signature_hex[0] = (forged_sig.signature_hex[0] == 'a') ? 'b' : 'a';
    const auto forged_denied = gateway.auditor_query(
        "Ahmed Hassan", cloud_bucket, {solo_sig, forged_sig},
        challenge.challenge_nonce_hex, challenge.expires_utc, "Forged-Auditor");
    EXPECT_FALSE(forged_denied.authorized);

    // 4. Two distinct valid offline Ed25519 signatures -> AUTHORIZED, returning ONLY TXN1 (NOT TXN2 "Ahmed-Electronics")
    const std::vector<vault_index::OfficerApproval> dual = {
        sign_offline(offline_priv_dir, "CBE-Officer-1", challenge.target_token, target_blob,
                     challenge.challenge_nonce_hex, challenge.expires_utc),
        sign_offline(offline_priv_dir, "CBE-Officer-2", challenge.target_token, target_blob,
                     challenge.challenge_nonce_hex, challenge.expires_utc)
    };

    const auto by_name = gateway.auditor_query(
        "Ahmed Hassan", cloud_bucket, dual,
        challenge.challenge_nonce_hex, challenge.expires_utc, "Dual-Auditor");
    EXPECT_TRUE(by_name.authorized);
    EXPECT_TRUE(by_name.found);
    EXPECT_NE(by_name.restored_csv.find("TXN1"), std::string::npos);
    EXPECT_EQ(by_name.restored_csv.find("TXN2"), std::string::npos);
    EXPECT_EQ(by_name.restored_csv.find("Ahmed-Electronics"), std::string::npos);

    // 4b. Replaying consumed challenge nonce must be DENIED
    const auto replay_denied = gateway.auditor_query(
        "Ahmed Hassan", cloud_bucket, dual,
        challenge.challenge_nonce_hex, challenge.expires_utc, "Replay-Auditor");
    EXPECT_FALSE(replay_denied.authorized);

    // 5. Searching directly by TOK_... with a freshly issued challenge must work identically
    const auto challenge2 = gateway.prepare_release_challenge(by_name.matched_token);
    ASSERT_EQ(challenge2.candidate_blobs.size(), 1u);
    const std::vector<vault_index::OfficerApproval> dual2 = {
        sign_offline(offline_priv_dir, "CBE-Officer-1", challenge2.target_token, challenge2.candidate_blobs[0],
                     challenge2.challenge_nonce_hex, challenge2.expires_utc),
        sign_offline(offline_priv_dir, "CBE-Officer-2", challenge2.target_token, challenge2.candidate_blobs[0],
                     challenge2.challenge_nonce_hex, challenge2.expires_utc)
    };
    const auto by_tok = gateway.auditor_query(
        by_name.matched_token, cloud_bucket, dual2,
        challenge2.challenge_nonce_hex, challenge2.expires_utc, "Dual-Auditor");
    EXPECT_TRUE(by_tok.authorized);
    EXPECT_TRUE(by_tok.found);
    EXPECT_NE(by_tok.restored_csv.find("Ahmed Hassan"), std::string::npos);

    // 6. Audit log hash chain must verify intact
    EXPECT_TRUE(gateway.metadata_index().verify_audit_chain());

    // 7. Tampering with vault_index.tsv must fail HMAC authentication on load
    {
        std::ofstream tamper(state_dir / "vault_index.tsv", std::ios::app);
        tamper << "MAP\tTOK_deadbeefcafebabe\t" << artifact.blob_name << "\n";
    }
    EXPECT_THROW(vault_gateway::GatewayEngine(state_dir, 2), std::runtime_error);
}

//! Verify that TokenVault persists BVTK-encrypted token maps on disk with zero plaintext PII leakage.
TEST(Tokenizer, PersistsAcrossReloadsEncryptedAtRest) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("test.kek"));
    std::array<uint8_t, 32> fixed_pepper{};
    fixed_pepper.fill(0x11);

    const auto token_file = dir.file("tokens.enc");
    std::string tok;
    {
        vault_token::TokenVault v1(token_file, kms, fixed_pepper);
        tok = v1.tokenize("Mona El-Sayed");
        v1.flush();
    }

    const auto raw_disk = vault_crypto::read_bytes_from_file(token_file.string());
    ASSERT_GT(raw_disk.size(), 84u);
    EXPECT_EQ(raw_disk[0], 'B');
    EXPECT_EQ(raw_disk[1], 'V');
    EXPECT_EQ(raw_disk[2], 'T');
    EXPECT_EQ(raw_disk[3], 'K');
    const std::string disk_str(reinterpret_cast<const char*>(raw_disk.data()), raw_disk.size());
    EXPECT_EQ(disk_str.find("Mona El-Sayed"), std::string::npos);

    {
        vault_token::TokenVault v2(token_file, kms, fixed_pepper);
        EXPECT_EQ(v2.detokenize(tok), "Mona El-Sayed");
    }
}

//! Verify that KMS-derived tokenizer pepper yields identical token lookups across separate KMS instances.
TEST(Tokenizer, DerivedPepperPersistsAcrossKmsInstances) {
    TempDir dir;
    const auto kek_path = dir.file("test.kek");
    const auto token_file = dir.file("tokens.tsv");
    std::string tok;

    {
        auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(kek_path);
        vault_token::TokenVault v1(token_file, kms);
        tok = v1.tokenize("Cross-Process Customer");
        v1.flush();
    }

    {
        auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(kek_path);
        vault_token::TokenVault v2(token_file, kms);
        EXPECT_EQ(v2.detokenize(tok), "Cross-Process Customer");
    }
}

//! Verify that KEK rotation aborts before mutating blobs or index when KMS forbids in-app rotation.
TEST(VaultHardening, HsmRotationFailsBeforeBlobOrIndexMutation) {
    TempDir dir;
    const auto state_dir = dir.file("bank_state");
    const auto cloud_bucket = dir.file("cloud_bucket");
    std::filesystem::create_directories(cloud_bucket);

    auto kms = std::make_shared<NonRotatableKmsProvider>();
    vault_gateway::GatewayEngine gateway(state_dir, 2, kms);

    const auto custom_csv = dir.file("hsm_rotation_tx.csv");
    {
        std::ofstream out(custom_csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n";
        out << "TXNHSM,2026-11-18T12:00:00Z,HSM Customer,30108110101000,EG380019000500000000263181000,41.10.20.30,500.00,HSM-Merchant\n";
    }

    const auto artifact = gateway.prepare_encrypted_offload(custom_csv);
    std::filesystem::copy_file(artifact.encrypted_file_path, cloud_bucket / artifact.blob_name);
    const auto blob_before = vault_crypto::read_bytes_from_file(
        (cloud_bucket / artifact.blob_name).string());
    const auto index_before = vault_crypto::read_bytes_from_file(
        (state_dir / "vault_index.tsv").string());

    EXPECT_THROW(
        gateway.rotate_master_kek(vault_crypto::generate_key(), cloud_bucket),
        std::runtime_error);
    EXPECT_FALSE(kms->rotate_called_);

    const auto blob_after = vault_crypto::read_bytes_from_file(
        (cloud_bucket / artifact.blob_name).string());
    const auto index_after = vault_crypto::read_bytes_from_file(
        (state_dir / "vault_index.tsv").string());
    EXPECT_EQ(blob_before, blob_after);
    EXPECT_EQ(index_before, index_after);
}

//! Verify that master KEK rotation rewraps DEKs, re-authenticates the audit chain, and preserves quorum decryption.
TEST(VaultHardening, MasterKekRotationRewrapsAndReauthenticates) {
    ScopedSoftwareKmsMode sw_kms_guard;
    TempDir dir;
    const auto state_dir        = dir.file("bank_state");
    const auto cloud_bucket     = dir.file("cloud_bucket");
    const auto offline_priv_dir = dir.file("offline_officers");
    std::filesystem::create_directories(cloud_bucket);
    setup_offline_officers(offline_priv_dir, state_dir / "officers");

    vault_gateway::GatewayEngine gateway(state_dir, 2);
    const auto custom_csv = dir.file("rotation_tx.csv");
    {
        std::ofstream out(custom_csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n";
        out << "TXNROT,2026-11-18T12:00:00Z,Rotation Customer,30108110101000,EG380019000500000000263181000,41.10.20.30,500.00,Safe-Merchant\n";
    }

    const auto artifact = gateway.prepare_encrypted_offload(custom_csv);
    std::filesystem::copy_file(artifact.encrypted_file_path, cloud_bucket / artifact.blob_name);
    EXPECT_TRUE(gateway.metadata_index().verify_audit_chain());

    gateway.rotate_master_kek(vault_crypto::generate_key(), cloud_bucket);

    EXPECT_TRUE(gateway.metadata_index().verify_audit_chain());
    const auto blob_entries = gateway.metadata_index().blob_entries();
    ASSERT_EQ(blob_entries.size(), 1u);
    EXPECT_FALSE(blob_entries[0].wrapped_dek_hex.empty());

    const auto challenge = gateway.prepare_release_challenge("Rotation Customer");
    ASSERT_EQ(challenge.candidate_blobs.size(), 1u);
    const std::vector<vault_index::OfficerApproval> dual = {
        sign_offline(offline_priv_dir, "CBE-Officer-1", challenge.target_token, challenge.candidate_blobs[0],
                     challenge.challenge_nonce_hex, challenge.expires_utc),
        sign_offline(offline_priv_dir, "CBE-Officer-2", challenge.target_token, challenge.candidate_blobs[0],
                     challenge.challenge_nonce_hex, challenge.expires_utc)
    };
    const auto result = gateway.auditor_query(
        "Rotation Customer", cloud_bucket, dual,
        challenge.challenge_nonce_hex, challenge.expires_utc);
    EXPECT_TRUE(result.authorized);
    EXPECT_TRUE(result.found);
    EXPECT_NE(result.restored_csv.find("Rotation Customer"), std::string::npos);
}

namespace {

//! Encode raw bytes as standard Base64 for test control-plane Ed25519 public key fixtures.
std::string b64_encode_test(const uint8_t* data, std::size_t len) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const bool has1 = (i + 1) < len;
        const bool has2 = (i + 2) < len;
        const uint32_t b1 = has1 ? data[i + 1] : 0;
        const uint32_t b2 = has2 ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back(has1 ? kTable[(triple >> 6) & 0x3F] : '=');
        out.push_back(has2 ? kTable[triple & 0x3F] : '=');
    }
    return out;
}

/*!
    Lightweight loopback HTTP server emulating an S3-compatible object store
    for multi-bucket erasure shard tests. Validates presence of AWS SigV4
    headers on PUT, GET, and HEAD requests and stores objects in memory.
*/
class MockS3Server {
public:
    MockS3Server()
        : acceptor_(ioc_, boost::asio::ip::tcp::endpoint(
                              boost::asio::ip::make_address("127.0.0.1"), 0)),
          port_(acceptor_.local_endpoint().port()) {
        start_accept();
        worker_ = std::thread([this]() { ioc_.run(); });
    }

    ~MockS3Server() { stop(); }

    //! Return the ephemeral loopback TCP port bound by this mock server.
    uint16_t port() const noexcept { return port_; }

    //! Stop accepting connections and join the background I/O worker thread.
    void stop() {
        if (stopped_.exchange(true)) return;
        boost::asio::post(ioc_, [this]() {
            boost::system::error_code ec;
            acceptor_.cancel(ec);
            acceptor_.close(ec);
        });
        if (worker_.joinable()) worker_.join();
    }

    //! Return the number of objects currently stored in this mock bucket.
    std::size_t object_count() const {
        std::lock_guard lock(mu_);
        return objects_.size();
    }

    //! Return the Authorization header observed on the most recent HTTP request.
    std::string last_auth_header() const {
        std::lock_guard lock(mu_);
        return last_auth_;
    }

private:
    //! Queue an asynchronous TCP accept for the next incoming S3 request.
    void start_accept() {
        if (stopped_.load()) return;
        auto sock = std::make_shared<boost::asio::ip::tcp::socket>(ioc_);
        acceptor_.async_accept(*sock, [this, sock](const boost::system::error_code& ec) {
            if (ec || stopped_.load()) return;
            handle_connection(*sock);
            start_accept();
        });
    }

    //! Parse a single HTTP request, check SigV4 headers, and serve PUT/GET/HEAD operations.
    void handle_connection(boost::asio::ip::tcp::socket& sock) {
        namespace beast = boost::beast;
        namespace http = beast::http;
        try {
            boost::system::error_code ec;
            beast::flat_buffer buf;
            http::request<http::vector_body<uint8_t>> req;
            http::read(sock, buf, req, ec);
            if (ec) return;

            {
                std::lock_guard lock(mu_);
                if (auto it = req.find(http::field::authorization); it != req.end()) {
                    last_auth_ = std::string(it->value());
                }
            }

            http::response<http::vector_body<uint8_t>> res;
            res.version(req.version());
            res.keep_alive(false);

            const std::string target(req.target());
            const std::string auth = req.count(http::field::authorization)
                ? std::string(req[http::field::authorization]) : "";
            if (auth.rfind("AWS4-HMAC-SHA256 ", 0) != 0 ||
                !req.count("x-amz-date") || !req.count("x-amz-content-sha256")) {
                res.result(http::status::forbidden);
            } else if (req.method() == http::verb::put) {
                std::lock_guard lock(mu_);
                objects_[target] = std::move(req.body());
                res.result(http::status::ok);
            } else if (req.method() == http::verb::get) {
                std::lock_guard lock(mu_);
                auto it = objects_.find(target);
                if (it == objects_.end()) {
                    res.result(http::status::not_found);
                } else {
                    res.result(http::status::ok);
                    res.body() = it->second;
                }
            } else if (req.method() == http::verb::head) {
                std::lock_guard lock(mu_);
                res.result(objects_.contains(target) ? http::status::ok : http::status::not_found);
            } else {
                res.result(http::status::method_not_allowed);
            }
            res.prepare_payload();
            http::write(sock, res, ec);
            sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        } catch (...) {
        }
    }

    boost::asio::io_context ioc_;                        //!< Boost.Asio I/O context driving the mock acceptor.
    boost::asio::ip::tcp::acceptor acceptor_;            //!< Loopback TCP acceptor for incoming HTTP requests.
    uint16_t port_ = 0;                                  //!< Ephemeral TCP port assigned by the OS.
    std::atomic<bool> stopped_{false};                   //!< Shutdown flag preventing new accepts.
    std::thread worker_;                                 //!< Background thread running ioc_.run().
    mutable std::mutex mu_;                              //!< Mutex guarding objects_ and last_auth_.
    std::map<std::string, std::vector<uint8_t>> objects_; //!< In-memory object store keyed by HTTP target path.
    std::string last_auth_;                              //!< Last Authorization header received by the server.
};

} // namespace

//
// Quorum Gate, BVL3 Streaming & Recovery
//

//! Verify quorum target-token binding, persisted single-use nonce replay rejection, and TTL expiry enforcement.
TEST(QuorumGate, ReplayAndExpiryAndTargetBinding) {
    TempDir dir;
    const auto cloud_bucket = dir.file("cloud");
    const auto state_dir = dir.file("state");
    const auto priv_dir = dir.file("priv");
    std::filesystem::create_directories(cloud_bucket);
    setup_offline_officers(priv_dir, state_dir / "officers");

    const auto csv = dir.file("tx.csv");
    {
        std::ofstream out(csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
            << "TXN1,2026-11-20T10:00:00Z,Ahmed Hassan,30108110101000,EG380019000500000000263181000,41.10.20.30,500.00,Carrefour\n";
    }

    std::string consumed_nonce;
    std::string consumed_expires;
    std::vector<vault_index::OfficerApproval> consumed_approvals;

    {
        vault_gateway::GatewayEngine gw(state_dir, 2);
        const auto art = gw.prepare_encrypted_offload(csv);
        std::filesystem::copy_file(art.encrypted_file_path, cloud_bucket / art.blob_name);

        const auto chal = gw.prepare_release_challenge("Ahmed Hassan");
        ASSERT_EQ(chal.challenge_nonce_hex.size(), 32u);
        ASSERT_EQ(chal.expires_utc.size(), 20u);
        ASSERT_EQ(chal.candidate_blobs.size(), 1u);

        consumed_nonce = chal.challenge_nonce_hex;
        consumed_expires = chal.expires_utc;
        consumed_approvals = {
            sign_offline(priv_dir, "CBE-Officer-1", chal.target_token, chal.candidate_blobs[0],
                         chal.challenge_nonce_hex, chal.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-2", chal.target_token, chal.candidate_blobs[0],
                         chal.challenge_nonce_hex, chal.expires_utc)
        };

        // Binding mismatch: wrong target token with valid nonce must fail
        const auto wrong_target = gw.auditor_query(
            "Mona El-Sayed", cloud_bucket, consumed_approvals,
            consumed_nonce, consumed_expires, "Aud");
        EXPECT_FALSE(wrong_target.authorized);

        // First valid query succeeds and consumes nonce
        const auto ok = gw.auditor_query(
            "Ahmed Hassan", cloud_bucket, consumed_approvals,
            consumed_nonce, consumed_expires, "Aud");
        EXPECT_TRUE(ok.authorized);
        EXPECT_TRUE(ok.found);

        // Immediate replay fails
        const auto replay = gw.auditor_query(
            "Ahmed Hassan", cloud_bucket, consumed_approvals,
            consumed_nonce, consumed_expires, "Aud");
        EXPECT_FALSE(replay.authorized);

        // Expired TTL (-10s) must fail even with valid signatures
        const auto exp_chal = gw.prepare_release_challenge("Ahmed Hassan", -10);
        const std::vector<vault_index::OfficerApproval> exp_approvals = {
            sign_offline(priv_dir, "CBE-Officer-1", exp_chal.target_token, exp_chal.candidate_blobs[0],
                         exp_chal.challenge_nonce_hex, exp_chal.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-2", exp_chal.target_token, exp_chal.candidate_blobs[0],
                         exp_chal.challenge_nonce_hex, exp_chal.expires_utc)
        };
        const auto expired_res = gw.auditor_query(
            "Ahmed Hassan", cloud_bucket, exp_approvals,
            exp_chal.challenge_nonce_hex, exp_chal.expires_utc, "Aud");
        EXPECT_FALSE(expired_res.authorized);
    }

    // Reload GatewayEngine from disk: consumed nonce must still be rejected
    vault_gateway::GatewayEngine reloaded(state_dir, 2);
    const auto persisted_replay = reloaded.auditor_query(
        "Ahmed Hassan", cloud_bucket, consumed_approvals,
        consumed_nonce, consumed_expires, "Aud");
    EXPECT_FALSE(persisted_replay.authorized);
}

//! Verify multi-frame BVL3 streaming encryption, tamper/frame-swap detection, and automatic legacy BVL2 decryption.
TEST(VaultCrypto, Bvl3StreamingAndAutoLegacyBvl2Decrypt) {
    const auto dek = vault_crypto::generate_key();
    std::string big_payload;
    big_payload.reserve(150 * 1024);
    for (int i = 0; i < 3000; ++i) {
        big_payload += "ROW_" + std::to_string(i) + ",TOK_deadbeefcafebabe,5000.00,Carrefour-Maadi\n";
    }

    std::stringstream encrypted(std::ios::in | std::ios::out | std::ios::binary);
    std::size_t total_written = 0;
    {
        vault_crypto::Bvl3EncryptingStreamBuf sbuf(encrypted, dek, "stream_test.enc");
        std::ostream out(&sbuf);
        out.write(big_payload.data(), static_cast<std::streamsize>(big_payload.size()));
        out.flush();
        total_written = sbuf.finalize();
    }
    const std::string ct_str = encrypted.str();
    ASSERT_EQ(ct_str.size(), total_written);
    ASSERT_GE(ct_str.size(), vault_crypto::BVL3_HEADER_LEN + 3 * vault_crypto::BVL3_FRAME_BYTES);
    EXPECT_EQ(ct_str.substr(0, 4), "BVL3");

    std::string restored;
    encrypted.clear();
    encrypted.seekg(0);
    vault_crypto::decrypt_stream_auto(
        encrypted, total_written, dek, "stream_test.enc",
        [&](std::string_view chunk) { restored.append(chunk); });
    EXPECT_EQ(restored, big_payload);

    // Corrupted ciphertext byte inside frame 1 must fail GCM authentication
    std::string tampered = ct_str;
    tampered[vault_crypto::BVL3_HEADER_LEN + vault_crypto::BVL3_FRAME_BYTES + 100] ^= 0x42;
    std::istringstream bad_in(tampered, std::ios::binary);
    std::string sink;
    EXPECT_THROW(
        vault_crypto::decrypt_stream_auto(
            bad_in, tampered.size(), dek, "stream_test.enc",
            [&](std::string_view chunk) { sink.append(chunk); }),
        std::runtime_error);

    // Frame swap attack (swap frame 0 and frame 1) must fail AAD / counter check
    std::string swapped = ct_str;
    std::vector<char> tmp_frame(vault_crypto::BVL3_FRAME_BYTES);
    const std::size_t f0 = vault_crypto::BVL3_HEADER_LEN;
    const std::size_t f1 = vault_crypto::BVL3_HEADER_LEN + vault_crypto::BVL3_FRAME_BYTES;
    std::memcpy(tmp_frame.data(), swapped.data() + f0, vault_crypto::BVL3_FRAME_BYTES);
    std::memcpy(swapped.data() + f0, swapped.data() + f1, vault_crypto::BVL3_FRAME_BYTES);
    std::memcpy(swapped.data() + f1, tmp_frame.data(), vault_crypto::BVL3_FRAME_BYTES);
    std::istringstream swap_in(swapped, std::ios::binary);
    EXPECT_THROW(
        vault_crypto::decrypt_stream_auto(
            swap_in, swapped.size(), dek, "stream_test.enc",
            [&](std::string_view chunk) { sink.append(chunk); }),
        std::runtime_error);

    // Legacy BVL2 blob auto-detection
    const std::string small = "TXN9,2026-01-01T00:00:00Z,TOK_1111222233334444,10.00,Fawry\n";
    const auto bvl2_bytes = vault_crypto::encrypt_envelope(small, dek, true, "legacy.enc");
    std::string bvl2_str(reinterpret_cast<const char*>(bvl2_bytes.data()), bvl2_bytes.size());
    std::istringstream bvl2_in(bvl2_str, std::ios::binary);
    std::string bvl2_restored;
    vault_crypto::decrypt_stream_auto(
        bvl2_in, bvl2_bytes.size(), dek, "legacy.enc",
        [&](std::string_view chunk) { bvl2_restored.append(chunk); });
    EXPECT_EQ(bvl2_restored, small);
}

//! Verify that streaming CSV sanitization and rehydration match batch mode and collect all emitted tokens.
TEST(Tokenizer, StreamingParityWithBatchAndTokenSet) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("k.kek"));
    vault_token::TokenVault vault(dir.file("tokens.enc"), kms);

    const std::string raw_csv =
        "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
        "TX1,2026-11-20T01:00:00Z,\"Ahmed, Hassan\",30108110101000,EG380019000500000000263181000,41.10.20.30,100.00,Carrefour\n"
        "TX2,2026-11-20T01:05:00Z,Mona El-Sayed,29901010102222,EG380019000500000000263181001,192.168.1.5,250.00,Fawry\n";

    std::istringstream in(raw_csv);
    std::ostringstream sanitized_stream;
    vault_token::SanitizeStats stream_stats{};
    std::unordered_set<std::string> extracted_tokens;
    vault.sanitize_csv_stream(in, sanitized_stream, &stream_stats, &extracted_tokens);

    EXPECT_EQ(stream_stats.records_processed, 2u);
    EXPECT_EQ(extracted_tokens.size(), 6u);

    const std::string batch_out = vault.sanitize_csv_batch(raw_csv);
    EXPECT_EQ(sanitized_stream.str(), batch_out);

    std::istringstream rehy_in(sanitized_stream.str());
    std::ostringstream rehy_out;
    vault.rehydrate_csv_stream(rehy_in, rehy_out);
    EXPECT_NE(rehy_out.str().find("\"Ahmed, Hassan\""), std::string::npos);
    EXPECT_NE(rehy_out.str().find("Mona El-Sayed"), std::string::npos);
}

//! Verify automatic 2-of-3 erasure shard recovery when the primary cloud blob is missing or corrupted.
TEST(VaultHardening, AutomaticTwoOfThreeErasureShardRecovery) {
    TempDir dir;
    const auto cloud_bucket = dir.file("cloud");
    const auto state_dir = dir.file("state");
    const auto priv_dir = dir.file("priv");
    std::filesystem::create_directories(cloud_bucket);
    setup_offline_officers(priv_dir, state_dir / "officers");

    const auto csv = dir.file("tx.csv");
    {
        std::ofstream out(csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
            << "TXN_REC,2026-11-20T12:00:00Z,Ahmed Hassan,30108110101000,EG380019000500000000263181000,41.10.20.30,777.00,InstaPay\n";
    }

    vault_gateway::GatewayEngine gw(state_dir, 2);
    const auto art = gw.prepare_encrypted_offload(csv);

    // Case A: Primary missing completely from cloud_bucket -> recovers from erasure shards
    {
        const auto c1 = gw.prepare_release_challenge("Ahmed Hassan");
        ASSERT_EQ(c1.candidate_blobs.size(), 1u);
        const std::vector<vault_index::OfficerApproval> ap1 = {
            sign_offline(priv_dir, "CBE-Officer-1", c1.target_token, c1.candidate_blobs[0],
                         c1.challenge_nonce_hex, c1.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-2", c1.target_token, c1.candidate_blobs[0],
                         c1.challenge_nonce_hex, c1.expires_utc)
        };
        const auto r1 = gw.auditor_query(
            "Ahmed Hassan", cloud_bucket, ap1, c1.challenge_nonce_hex, c1.expires_utc, "Rec-Aud-1");
        EXPECT_TRUE(r1.authorized);
        EXPECT_TRUE(r1.found);
        EXPECT_TRUE(r1.recovered_from_shards);
        EXPECT_NE(r1.restored_csv.find("TXN_REC"), std::string::npos);
    }

    // Case B: Corrupted primary in cloud_bucket + deleted shard 2 -> recovers from shards 0 & 1
    {
        const auto cloud_blob = cloud_bucket / art.blob_name;
        std::filesystem::copy_file(art.encrypted_file_path, cloud_blob);
        auto corrupted = vault_crypto::read_bytes_from_file(cloud_blob.string());
        corrupted[corrupted.size() - 10] ^= 0xFF;
        vault_crypto::write_bytes_to_file(cloud_blob.string(), corrupted);

        std::filesystem::remove(state_dir / "erasure_shards" / (art.blob_name + ".shard2"));

        const auto c2 = gw.prepare_release_challenge("Ahmed Hassan");
        const std::vector<vault_index::OfficerApproval> ap2 = {
            sign_offline(priv_dir, "CBE-Officer-1", c2.target_token, c2.candidate_blobs[0],
                         c2.challenge_nonce_hex, c2.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-3", c2.target_token, c2.candidate_blobs[0],
                         c2.challenge_nonce_hex, c2.expires_utc)
        };
        const auto r2 = gw.auditor_query(
            "Ahmed Hassan", cloud_bucket, ap2, c2.challenge_nonce_hex, c2.expires_utc, "Rec-Aud-2");
        EXPECT_TRUE(r2.authorized);
        EXPECT_TRUE(r2.found);
        EXPECT_TRUE(r2.recovered_from_shards);
        EXPECT_NE(r2.restored_csv.find("Ahmed Hassan"), std::string::npos);
    }

    EXPECT_TRUE(gw.metadata_index().verify_audit_chain());
    std::ifstream log_in(state_dir / "regtech_audit.log");
    const std::string log_str((std::istreambuf_iterator<char>(log_in)), std::istreambuf_iterator<char>());
    EXPECT_NE(log_str.find("SHARD_RECOVERY"), std::string::npos);
}

//! Verify that an interrupted KEK rotation rolls back cleanly from .rotation_backup on GatewayEngine restart.
TEST(VaultHardening, CrashSafeKekRotationRecoveryOnRestart) {
    ScopedSoftwareKmsMode sw_kms_guard;
    TempDir dir;
    const auto state_dir = dir.file("state");
    const auto cloud_dir = dir.file("cloud");
    const auto priv_dir = dir.file("priv");
    std::filesystem::create_directories(cloud_dir);
    setup_offline_officers(priv_dir, state_dir / "officers");

    const auto csv = dir.file("tx.csv");
    {
        std::ofstream out(csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
            << "TXN_SAFE,2026-11-20T13:00:00Z,Salma Ibrahim,30108110101000,EG380019000500000000263181000,41.10.20.30,900.00,Amazon\n";
    }

    std::string blob_name;
    {
        vault_gateway::GatewayEngine gw(state_dir, 2);
        const auto art = gw.prepare_encrypted_offload(csv);
        blob_name = art.blob_name;
        std::filesystem::copy_file(art.encrypted_file_path, cloud_dir / blob_name);
    }

    // Simulate crash mid-rotation: stage backup files + journal = IN_PROGRESS, then corrupt live files
    const auto backup_dir = state_dir / ".rotation_backup";
    std::filesystem::create_directories(backup_dir);
    std::filesystem::copy_file(state_dir / "hsm_master.kek", backup_dir / "hsm_master.kek");
    std::filesystem::copy_file(state_dir / "vault_tokens.enc", backup_dir / "vault_tokens.enc");
    std::filesystem::copy_file(state_dir / "vault_index.tsv", backup_dir / "vault_index.tsv");
    std::filesystem::copy_file(state_dir / "regtech_audit.log", backup_dir / "regtech_audit.log");
    vault_crypto::write_secret_file_0600(state_dir / "rotation.journal", "IN_PROGRESS\n");

    vault_crypto::write_secret_file_0600(state_dir / "vault_index.tsv", "CORRUPTED_MID_ROTATION\n");
    vault_crypto::write_secret_file_0600(state_dir / "hsm_master.kek", "CORRUPTED_KEK\n");

    // Constructing GatewayEngine must automatically roll back from .rotation_backup
    vault_gateway::GatewayEngine recovered(state_dir, 2);
    EXPECT_FALSE(std::filesystem::exists(state_dir / "rotation.journal"));
    EXPECT_FALSE(std::filesystem::exists(backup_dir));
    EXPECT_TRUE(recovered.metadata_index().verify_audit_chain());

    const auto chal = recovered.prepare_release_challenge("Salma Ibrahim");
    ASSERT_EQ(chal.candidate_blobs.size(), 1u);
    const std::vector<vault_index::OfficerApproval> ap = {
        sign_offline(priv_dir, "CBE-Officer-1", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc),
        sign_offline(priv_dir, "CBE-Officer-2", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc)
    };
    const auto q = recovered.auditor_query(
        "Salma Ibrahim", cloud_dir, ap, chal.challenge_nonce_hex, chal.expires_utc, "Crash-Test");
    EXPECT_TRUE(q.authorized);
    EXPECT_TRUE(q.found);
    EXPECT_NE(q.restored_csv.find("TXN_SAFE"), std::string::npos);
}

//
// S3 Multi-Bucket Sharding, Control Plane & PKCS#11 HSM
//

//! Verify S3 URL parsing, deterministic AWS SigV4 signing, and 2-of-3 shard recovery across a bucket outage.
TEST(S3ShardBackend, ParseUrlSigV4AndMockMultiBucketRecovery) {
    const auto parsed = vault_gateway::parse_s3_endpoint_url(
        "https://AKIATEST:SECRETTEST@s3.eu-central-1.amazonaws.com:8443/blindvault-b0/prod/shards");
    EXPECT_TRUE(parsed.use_tls);
    EXPECT_EQ(parsed.host, "s3.eu-central-1.amazonaws.com");
    EXPECT_EQ(parsed.port, "8443");
    EXPECT_EQ(parsed.bucket, "blindvault-b0");
    EXPECT_EQ(parsed.key_prefix, "prod/shards");
    EXPECT_EQ(parsed.access_key, "AKIATEST");
    EXPECT_EQ(parsed.secret_key, "SECRETTEST");

    vault_gateway::S3BucketConfig sig_cfg;
    sig_cfg.use_tls = false;
    sig_cfg.host = "127.0.0.1";
    sig_cfg.port = "9000";
    sig_cfg.bucket = "shard0";
    sig_cfg.region = "us-east-1";
    sig_cfg.access_key = "AKIAEXAMPLE";
    sig_cfg.secret_key = "SECRETEXAMPLE";

    const auto hdr1 = vault_gateway::sign_aws_v4("PUT", sig_cfg, "blob.enc.shard0", {1, 2, 3}, "20261120T120000Z");
    const auto hdr2 = vault_gateway::sign_aws_v4("PUT", sig_cfg, "blob.enc.shard0", {1, 2, 3}, "20261120T120000Z");
    EXPECT_EQ(hdr1.authorization, hdr2.authorization);
    EXPECT_NE(hdr1.authorization.find("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261120/us-east-1/s3/aws4_request"),
              std::string::npos);
    EXPECT_EQ(hdr1.host_header, "127.0.0.1:9000");

    // Embedded 3-bucket mock HTTP S3 cluster
    MockS3Server s0, s1, s2;
    auto make_cfg = [](uint16_t port, const std::string& bucket) {
        vault_gateway::S3BucketConfig c;
        c.use_tls = false;
        c.host = "127.0.0.1";
        c.port = std::to_string(port);
        c.bucket = bucket;
        c.region = "us-east-1";
        c.access_key = "minioadmin";
        c.secret_key = "minioadmin";
        c.timeout_ms = 2000;
        return c;
    };

    auto backend = std::make_shared<vault_gateway::S3MultiBucketShardBackend>(
        std::array<vault_gateway::S3BucketConfig, 3>{
            make_cfg(s0.port(), "blindvault-shard0"),
            make_cfg(s1.port(), "blindvault-shard1"),
            make_cfg(s2.port(), "blindvault-shard2")
        });

    TempDir dir;
    const auto state_dir = dir.file("state");
    const auto empty_cloud = dir.file("empty_cloud");
    const auto priv_dir = dir.file("priv");
    std::filesystem::create_directories(empty_cloud);
    setup_offline_officers(priv_dir, state_dir / "officers");

    const auto csv = dir.file("s3_tx.csv");
    {
        std::ofstream out(csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
            << "TXN_S3,2026-11-20T14:00:00Z,Mostafa Adel,30108110101000,EG380019000500000000263181000,41.10.20.30,1200.00,Talabat\n";
    }

    vault_gateway::GatewayEngine gw(state_dir, 2, nullptr, backend);
    const auto art = gw.prepare_encrypted_offload(csv);

    EXPECT_EQ(s0.object_count(), 1u);
    EXPECT_EQ(s1.object_count(), 1u);
    EXPECT_EQ(s2.object_count(), 1u);
    EXPECT_TRUE(backend->head_shard(art.blob_name, 1));
    EXPECT_EQ(s0.last_auth_header().rfind("AWS4-HMAC-SHA256 ", 0), 0u);

    // Outage: take bucket 0 offline and query empty cloud dir -> 2-of-3 recovery from buckets 1 & 2
    s0.stop();

    const auto chal = gw.prepare_release_challenge("Mostafa Adel");
    ASSERT_EQ(chal.candidate_blobs.size(), 1u);
    const std::vector<vault_index::OfficerApproval> ap = {
        sign_offline(priv_dir, "CBE-Officer-1", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc),
        sign_offline(priv_dir, "CBE-Officer-2", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc)
    };
    const auto res = gw.auditor_query(
        "Mostafa Adel", empty_cloud, ap, chal.challenge_nonce_hex, chal.expires_utc, "S3-Aud");
    EXPECT_TRUE(res.authorized);
    EXPECT_TRUE(res.found);
    EXPECT_TRUE(res.recovered_from_shards);
    EXPECT_NE(res.restored_csv.find("TXN_S3"), std::string::npos);
}

//! Verify control URL parsing and Ed25519 UDP reflection packet authentication for IPv4, IPv6, tampering, and nonce mismatch.
TEST(ControlClient, VerifiesEd25519UdpReflectionIpv4AndIpv6) {
    const auto ep1 = control_plane::parse_control_url("https://ctrl.example.com/ws");
    EXPECT_TRUE(ep1.use_tls);
    EXPECT_EQ(ep1.host, "ctrl.example.com");
    EXPECT_EQ(ep1.port, "443");

    const auto ep2 = control_plane::parse_control_url("wss://[::1]:8443");
    EXPECT_TRUE(ep2.use_tls);
    EXPECT_EQ(ep2.host, "::1");
    EXPECT_EQ(ep2.port, "8443");

    using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    PkeyCtx kctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), &EVP_PKEY_CTX_free);
    ASSERT_EQ(EVP_PKEY_keygen_init(kctx.get()), 1);
    EVP_PKEY* raw_key = nullptr;
    ASSERT_EQ(EVP_PKEY_keygen(kctx.get(), &raw_key), 1);
    Pkey key(raw_key, &EVP_PKEY_free);

    std::array<uint8_t, 32> raw_pub{};
    std::size_t pub_len = raw_pub.size();
    ASSERT_EQ(EVP_PKEY_get_raw_public_key(key.get(), raw_pub.data(), &pub_len), 1);
    const std::string pub_b64 = b64_encode_test(raw_pub.data(), pub_len);

    auto make_packet = [&](uint8_t ip_ver, const std::vector<uint8_t>& ip_bytes,
                           uint16_t port, uint64_t ts, const std::array<uint8_t, 16>& nonce) {
        std::vector<uint8_t> pkt{'B', 'V', 'S', 'T'};
        pkt.insert(pkt.end(), nonce.begin(), nonce.end());
        pkt.push_back(ip_ver);
        pkt.insert(pkt.end(), ip_bytes.begin(), ip_bytes.end());
        pkt.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
        pkt.push_back(static_cast<uint8_t>(port & 0xFF));
        for (int i = 7; i >= 0; --i) {
            pkt.push_back(static_cast<uint8_t>((ts >> (i * 8)) & 0xFF));
        }

        MdCtx mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        std::array<uint8_t, 64> sig{};
        std::size_t sig_len = sig.size();
        EVP_DigestSignInit(mctx.get(), nullptr, nullptr, nullptr, key.get());
        EVP_DigestSign(mctx.get(), sig.data(), &sig_len, pkt.data(), pkt.size());
        pkt.insert(pkt.end(), sig.begin(), sig.end());
        return pkt;
    };

    const std::array<uint8_t, 16> nonce{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const auto v4_pkt = make_packet(4, {203, 0, 113, 42}, 51820, 1700000000ULL, nonce);
    const auto v4 = control_plane::ControlClient::verify_udp_reflection_packet(v4_pkt, pub_b64, nonce);
    ASSERT_TRUE(v4.has_value());
    EXPECT_EQ(v4->ip, "203.0.113.42");
    EXPECT_EQ(v4->port, 51820u);
    EXPECT_EQ(v4->timestamp, 1700000000ULL);

    // IPv6 check
    const auto v6_addr = boost::asio::ip::make_address_v6("2001:db8::42").to_bytes();
    const auto v6_pkt = make_packet(
        6, std::vector<uint8_t>(v6_addr.begin(), v6_addr.end()), 4433, 1700000123ULL, nonce);
    const auto v6 = control_plane::ControlClient::verify_udp_reflection_packet(v6_pkt, pub_b64, nonce);
    ASSERT_TRUE(v6.has_value());
    EXPECT_EQ(v6->ip, "2001:db8::42");
    EXPECT_EQ(v6->port, 4433u);

    // Tamper port byte -> signature invalid
    auto bad_port = v4_pkt;
    bad_port[25] ^= 0x01;
    EXPECT_FALSE(control_plane::ControlClient::verify_udp_reflection_packet(bad_port, pub_b64, nonce).has_value());

    // Tamper signature -> invalid
    auto bad_sig = v4_pkt;
    bad_sig.back() ^= 0xFF;
    EXPECT_FALSE(control_plane::ControlClient::verify_udp_reflection_packet(bad_sig, pub_b64, nonce).has_value());

    // Wrong nonce -> rejected
    std::array<uint8_t, 16> other_nonce{};
    EXPECT_FALSE(control_plane::ControlClient::verify_udp_reflection_packet(v4_pkt, pub_b64, other_nonce).has_value());
}

//! Verify PKCS#11 SoftHSMv2 non-extractable KEK offload, cross-instance reload, and quorum audit release.
TEST(VaultHsm, Pkcs11HardwareRoundTripAndNonExtractableKek) {
#ifdef _WIN32
    GTEST_SKIP() << "POSIX PKCS#11 SoftHSMv2 test skipped on Windows";
#else
    const char* mod = std::getenv("BLINDVAULT_PKCS11_MODULE");
    const char* pin = std::getenv("BLINDVAULT_PKCS11_PIN");
    if (!mod || !*mod || !pin || !*pin) {
        GTEST_SKIP() << "Set BLINDVAULT_PKCS11_MODULE and BLINDVAULT_PKCS11_PIN to run SoftHSMv2 test";
    }

    TempDir dir;
    const auto state_dir = dir.file("hsm_state");
    const auto cloud_dir = dir.file("hsm_cloud");
    const auto priv_dir = dir.file("hsm_priv");
    std::filesystem::create_directories(cloud_dir);
    setup_offline_officers(priv_dir, state_dir / "officers");

    const auto csv = dir.file("hsm_tx.csv");
    {
        std::ofstream out(csv);
        out << "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
            << "TXN_HSM,2026-11-20T15:00:00Z,Nourhan Tarek,30108110101000,EG380019000500000000263181000,41.10.20.30,1500.00,WE-Telecom\n";
    }

    auto hsm1 = std::make_shared<vault_kms::Pkcs11HsmProvider>(mod, pin);
    EXPECT_TRUE(hsm1->is_master_kek_non_extractable());
    EXPECT_FALSE(hsm1->can_rotate_master_kek_in_app());

    {
        vault_gateway::GatewayEngine gw(state_dir, 2, hsm1);
        const auto art = gw.prepare_encrypted_offload(csv);
        std::filesystem::copy_file(art.encrypted_file_path, cloud_dir / art.blob_name);
        EXPECT_TRUE(gw.metadata_index().verify_audit_chain());
    }

    // Reopen with a second Pkcs11HsmProvider instance verifying CKR_CRYPTOKI_ALREADY_INITIALIZED & persistence
    auto hsm2 = std::make_shared<vault_kms::Pkcs11HsmProvider>(mod, pin);
    vault_gateway::GatewayEngine gw2(state_dir, 2, hsm2);
    const auto chal = gw2.prepare_release_challenge("Nourhan Tarek");
    ASSERT_EQ(chal.candidate_blobs.size(), 1u);
    const std::vector<vault_index::OfficerApproval> ap = {
        sign_offline(priv_dir, "CBE-Officer-1", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc),
        sign_offline(priv_dir, "CBE-Officer-2", chal.target_token, chal.candidate_blobs[0],
                     chal.challenge_nonce_hex, chal.expires_utc)
    };
    const auto res = gw2.auditor_query(
        "Nourhan Tarek", cloud_dir, ap, chal.challenge_nonce_hex, chal.expires_utc, "HSM-Aud");
    EXPECT_TRUE(res.authorized);
    EXPECT_TRUE(res.found);
    EXPECT_NE(res.restored_csv.find("TXN_HSM"), std::string::npos);
    EXPECT_TRUE(gw2.metadata_index().verify_audit_chain());
#endif
}

//
// RFC 4180 Streaming CSV Parser & Strict Schema Validation
//

//! Verify chunk-boundary invariance, multi-line quoted CSV sanitization/rehydration, and KEK rotation parity.
TEST(Tokenizer, Rfc4180MultilineQuotedFieldsAndEscapedQuotes) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("rfc.kek"));
    const auto tok_path = dir.file("rfc_tokens.enc");

    const std::string raw_csv =
        "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\r\n"
        "TX_ML1,2026-11-23T01:00:00Z,\"Ahmed\n\"\"The Boss\"\"\nHassan\",30108110101000,"
        "EG380019000500000000263181000,41.10.20.30,1500.00,\"Carrefour\r\n\"\"Maadi\"\", Branch\"\r\n"
        "TX_ML2,2026-11-23T01:05:00Z,\"Mona, \"\"VIP\"\" El-Sayed\",29901010102222,"
        "EG380019000500000000263181001,10.0.0.5,250.00,\"LineA\nLineB\"";

    // 1. Verify chunk-boundary invariance (1-byte chunks vs single buffer)
    std::vector<std::vector<std::string>> whole_records;
    {
        vault_token::CsvStreamParser parser;
        auto cb = [&](const std::vector<std::string>& fields, std::size_t, std::size_t) {
            whole_records.push_back(fields);
        };
        parser.feed(raw_csv, cb);
        parser.finish(cb);
    }
    std::vector<std::vector<std::string>> byte_records;
    {
        vault_token::CsvStreamParser parser;
        auto cb = [&](const std::vector<std::string>& fields, std::size_t, std::size_t) {
            byte_records.push_back(fields);
        };
        for (std::size_t i = 0; i < raw_csv.size(); ++i) {
            parser.feed(std::string_view(&raw_csv[i], 1), cb);
        }
        parser.finish(cb);
    }
    ASSERT_EQ(whole_records, byte_records);
    ASSERT_EQ(whole_records.size(), 3u);
    EXPECT_EQ(whole_records[1][2], "Ahmed\n\"The Boss\"\nHassan");
    EXPECT_EQ(whole_records[1][7], "Carrefour\r\n\"Maadi\", Branch");
    EXPECT_EQ(whole_records[2][2], "Mona, \"VIP\" El-Sayed");
    EXPECT_EQ(whole_records[2][7], "LineA\nLineB");

    // 2. Streaming vs batch sanitization & rehydration parity
    std::string sanitized_stream_str;
    {
        vault_token::TokenVault vault(tok_path, kms);
        std::istringstream in(raw_csv);
        std::ostringstream out;
        vault_token::SanitizeStats stats{};
        std::unordered_set<std::string> tokens;
        vault.sanitize_csv_stream(in, out, &stats, &tokens);

        EXPECT_EQ(stats.records_processed, 2u);
        EXPECT_EQ(stats.pii_fields_tokenized, 6u);
        EXPECT_EQ(stats.ips_masked, 2u);
        EXPECT_EQ(tokens.size(), 6u);
        for (const auto& t : tokens) {
            EXPECT_EQ(t.size(), vault_token::TOKEN_TOTAL_LEN);
        }

        sanitized_stream_str = out.str();
        const std::string sanitized_batch = vault.sanitize_csv_batch(raw_csv);
        EXPECT_EQ(sanitized_stream_str, sanitized_batch);

        // Raw PII must not leak into sanitized CSV
        EXPECT_EQ(sanitized_stream_str.find("The Boss"), std::string::npos);
        EXPECT_EQ(sanitized_stream_str.find("Mona"), std::string::npos);
        EXPECT_NE(sanitized_stream_str.find("REDACTED_IP"), std::string::npos);
    }

    // 3. Reload persisted TokenVault from disk and verify multi-line PII rehydration
    {
        vault_token::TokenVault reloaded(tok_path, kms);
        std::istringstream in(sanitized_stream_str);
        std::ostringstream rehy_stream;
        reloaded.rehydrate_csv_stream(in, rehy_stream);
        const std::string rehy_batch = reloaded.rehydrate_csv_batch(sanitized_stream_str);
        EXPECT_EQ(rehy_stream.str(), rehy_batch);

        std::vector<std::vector<std::string>> restored_rows;
        vault_token::CsvStreamParser check_parser;
        auto cb = [&](const std::vector<std::string>& fields, std::size_t, std::size_t) {
            restored_rows.push_back(fields);
        };
        check_parser.feed(rehy_stream.str(), cb);
        check_parser.finish(cb);
        ASSERT_EQ(restored_rows.size(), 3u);
        EXPECT_EQ(restored_rows[1][2], "Ahmed\n\"The Boss\"\nHassan");
        EXPECT_EQ(restored_rows[1][7], "Carrefour\r\n\"Maadi\", Branch");
        EXPECT_EQ(restored_rows[2][2], "Mona, \"VIP\" El-Sayed");
        EXPECT_EQ(restored_rows[2][7], "LineA\nLineB");
    }

    // 4. End-to-end GatewayEngine offload + 2-of-3 quorum audit + KEK rotation with multi-line CSV
    {
        ScopedSoftwareKmsMode sw_kms_guard;
        const auto state_dir = dir.file("gw_state");
        const auto cloud_dir = dir.file("gw_cloud");
        const auto priv_dir = dir.file("gw_priv");
        std::filesystem::create_directories(cloud_dir);
        setup_offline_officers(priv_dir, state_dir / "officers");

        const auto csv_file = dir.file("multiline.csv");
        {
            std::ofstream f(csv_file, std::ios::binary);
            f.write(raw_csv.data(), static_cast<std::streamsize>(raw_csv.size()));
        }

        vault_gateway::GatewayEngine gw(state_dir, 2);
        const auto art = gw.prepare_encrypted_offload(csv_file);
        EXPECT_EQ(art.stats.records_processed, 2u);
        std::filesystem::copy_file(art.encrypted_file_path, cloud_dir / art.blob_name);

        const std::string target = "Ahmed\n\"The Boss\"\nHassan";
        const auto chal = gw.prepare_release_challenge(target);
        ASSERT_EQ(chal.candidate_blobs.size(), 1u);
        const std::vector<vault_index::OfficerApproval> ap = {
            sign_offline(priv_dir, "CBE-Officer-1", chal.target_token, chal.candidate_blobs[0],
                         chal.challenge_nonce_hex, chal.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-2", chal.target_token, chal.candidate_blobs[0],
                         chal.challenge_nonce_hex, chal.expires_utc)
        };
        const auto res = gw.auditor_query(
            target, cloud_dir, ap, chal.challenge_nonce_hex, chal.expires_utc, "ML-Aud");
        EXPECT_TRUE(res.authorized);
        EXPECT_TRUE(res.found);
        EXPECT_NE(res.restored_csv.find("TX_ML1"), std::string::npos);
        EXPECT_EQ(res.restored_csv.find("TX_ML2"), std::string::npos);
        EXPECT_NE(res.restored_csv.find("\"\"The Boss\"\""), std::string::npos);

        // Rotate KEK on multi-line blob and verify re-query still works
        gw.rotate_master_kek(vault_crypto::generate_key(), cloud_dir);
        const auto chal2 = gw.prepare_release_challenge(target);
        ASSERT_EQ(chal2.candidate_blobs.size(), 1u);
        const std::vector<vault_index::OfficerApproval> ap2 = {
            sign_offline(priv_dir, "CBE-Officer-1", chal2.target_token, chal2.candidate_blobs[0],
                         chal2.challenge_nonce_hex, chal2.expires_utc),
            sign_offline(priv_dir, "CBE-Officer-2", chal2.target_token, chal2.candidate_blobs[0],
                         chal2.challenge_nonce_hex, chal2.expires_utc)
        };
        const auto res2 = gw.auditor_query(
            target, cloud_dir, ap2, chal2.challenge_nonce_hex, chal2.expires_utc, "ML-Aud-2");
        EXPECT_TRUE(res2.authorized);
        EXPECT_TRUE(res2.found);
        EXPECT_NE(res2.restored_csv.find("TX_ML1"), std::string::npos);
    }
}

//! Verify that both batch and streaming CSV paths reject under/over-column rows, unclosed quotes, and stray quotes.
TEST(Tokenizer, StrictSchemaValidationRejectsMalformedCsv) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("strict.kek"));
    vault_token::TokenVault vault(dir.file("strict_tokens.enc"), kms);

    auto expect_both_throw = [&](const std::string& bad_csv, const std::string& expected_substr) {
        try {
            (void)vault.sanitize_csv_batch(bad_csv);
            FAIL() << "sanitize_csv_batch did not throw for malformed CSV: " << bad_csv;
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find(expected_substr), std::string::npos)
                << "Unexpected error message: " << e.what();
        }
        try {
            std::istringstream in(bad_csv);
            std::ostringstream out;
            vault.sanitize_csv_stream(in, out);
            FAIL() << "sanitize_csv_stream did not throw for malformed CSV: " << bad_csv;
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find(expected_substr), std::string::npos)
                << "Unexpected error message: " << e.what();
        }
    };

    const std::string hdr =
        "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n";

    // 1. Under-column row (< 8 columns)
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,Ahmed,30108110101000,EG3800,41.1.2.3,100.00\n",
        "expected exactly 8 columns, got 7");

    // 2. Over-column row (> 8 columns — previously truncated silently)
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,Ahmed,30108110101000,EG3800,41.1.2.3,100.00,Carrefour,EXTRA_COL\n",
        "expected exactly 8 columns, got 9");

    // 3. Unclosed quoted field at EOF (single-line)
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,\"Ahmed Hassan,30108110101000,EG3800,41.1.2.3,100.00,Carrefour",
        "unclosed quoted field at EOF");

    // 4. Unclosed quoted field spanning multiple lines at EOF
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,\"Ahmed\nHassan\n",
        "unclosed quoted field at EOF");

    // 5. Unescaped quote inside unquoted field
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,Ah\"med,30108110101000,EG3800,41.1.2.3,100.00,Carrefour\n",
        "unescaped quote inside unquoted field");

    // 6. Trailing characters after closing quote
    expect_both_throw(
        hdr + "TX1,2026-11-23T00:00:00Z,\"Ahmed\"trailing,30108110101000,EG3800,41.1.2.3,100.00,Carrefour\n",
        "unexpected character");

    // 7. Blank line in the middle (must not be silently skipped)
    expect_both_throw(
        hdr + "\nTX1,2026-11-23T00:00:00Z,Ahmed,30108110101000,EG3800,41.1.2.3,100.00,Carrefour\n",
        "expected exactly 8 columns, got 1");

    // 8. Rehydrate must also reject malformed rows (< 8 and > 8)
    EXPECT_THROW(
        vault.rehydrate_csv_batch(
            "tx_id,timestamp,customer_token,national_id_token,iban_token,ip_status,amount_egp,merchant\n"
            "TX1,2026-11-23T00:00:00Z,TOK_1,TOK_2,TOK_3,REDACTED_IP,100.00,Shop,EXTRA\n"),
        std::runtime_error);
}

//
// 128-Bit Tokenization & Deterministic Collision Resolution
//

namespace vault_token {
//! Friend test accessor exposing internal token candidate derivation and map injection for collision tests.
struct TokenVaultTestAccessor {
    //! Compute the deterministic 128-bit candidate token for a given input and collision attempt index.
    static std::string compute_candidate(const TokenVault& v,
                                         std::string_view input,
                                         std::uint64_t attempt) {
        std::lock_guard<std::mutex> lock(v.mutex_);
        return v.compute_token_unlocked(input, attempt);
    }

    //! Inject a pre-existing token-to-plaintext mapping to force deterministic hash collisions in tests.
    static void inject_reverse_mapping(TokenVault& v,
                                       const std::string& token,
                                       const std::string& raw) {
        std::lock_guard<std::mutex> lock(v.mutex_);
        v.reverse_map_[token] = raw;
        v.forward_map_[raw] = token;
        v.dirty_ = true;
    }
};
} // namespace vault_token

//! Verify deterministic 128-bit collision rehashing across chained collisions and reloads without aliasing.
TEST(Tokenizer, Token128BitAndDeterministicCollisionResolution) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("col.kek"));
    std::array<uint8_t, 32> fixed_pepper{};
    fixed_pepper.fill(0x5A);

    const auto store_path = dir.file("col_tokens.enc");
    std::string expected_attempt0;
    std::string expected_attempt1;
    std::string expected_attempt2;
    std::string resolved_double_collision;

    {
        vault_token::TokenVault vault(store_path, kms, fixed_pepper);

        // Compute the base (attempt=0) and collision-rehashed (attempt=1, attempt=2) 128-bit tokens
        expected_attempt0 = vault_token::TokenVaultTestAccessor::compute_candidate(vault, "Customer-B", 0);
        expected_attempt1 = vault_token::TokenVaultTestAccessor::compute_candidate(vault, "Customer-B", 1);
        expected_attempt2 = vault_token::TokenVaultTestAccessor::compute_candidate(vault, "Customer-B", 2);

        ASSERT_EQ(expected_attempt0.size(), 36u);
        ASSERT_EQ(expected_attempt1.size(), 36u);
        ASSERT_EQ(expected_attempt2.size(), 36u);
        EXPECT_NE(expected_attempt0, expected_attempt1);
        EXPECT_NE(expected_attempt1, expected_attempt2);
        EXPECT_NE(expected_attempt0, expected_attempt2);

        // Force a collision on attempt=0 by pre-assigning expected_attempt0 to a DIFFERENT raw value
        vault_token::TokenVaultTestAccessor::inject_reverse_mapping(vault, expected_attempt0, "Customer-A");

        // Also force a chained collision on attempt=1 -> must deterministically resolve to attempt=2
        vault_token::TokenVaultTestAccessor::inject_reverse_mapping(vault, expected_attempt1, "Customer-C");

        resolved_double_collision = vault.tokenize("Customer-B");
        EXPECT_EQ(resolved_double_collision, expected_attempt2);
        EXPECT_NE(resolved_double_collision, expected_attempt0);
        EXPECT_NE(resolved_double_collision, expected_attempt1);

        // Existing entries must NEVER be overwritten or aliased
        EXPECT_EQ(vault.detokenize(expected_attempt0), "Customer-A");
        EXPECT_EQ(vault.detokenize(expected_attempt1), "Customer-C");
        EXPECT_EQ(vault.detokenize(resolved_double_collision), "Customer-B");

        // Subsequent calls return the exact same resolved token
        EXPECT_EQ(vault.tokenize("Customer-B"), resolved_double_collision);
        vault.flush();
    }

    // Verify determinism across an independent vault with the same collision state
    {
        vault_token::TokenVault fresh_vault(dir.file("col_tokens_2.enc"), kms, fixed_pepper);
        vault_token::TokenVaultTestAccessor::inject_reverse_mapping(fresh_vault, expected_attempt0, "Customer-A");
        vault_token::TokenVaultTestAccessor::inject_reverse_mapping(fresh_vault, expected_attempt1, "Customer-C");
        EXPECT_EQ(fresh_vault.tokenize("Customer-B"), resolved_double_collision);
    }

    // Verify persisted collision-resolved mappings reload cleanly from disk
    {
        vault_token::TokenVault reloaded(store_path, kms, fixed_pepper);
        EXPECT_EQ(reloaded.detokenize(expected_attempt0), "Customer-A");
        EXPECT_EQ(reloaded.detokenize(expected_attempt1), "Customer-C");
        EXPECT_EQ(reloaded.detokenize(resolved_double_collision), "Customer-B");
    }
}

//
// Atomic, Durable, 0600 Secret File Writer
//

#ifndef _WIN32
namespace {

/*!
    Fault-injection state and call recorder for POSIX file I/O shims
    (open, write, fsync, close, rename, unlink). Used to verify exact
    durability ordering, partial-write/EINTR retries, errno preservation,
    and staging-file cleanup across simulated syscall failures.
*/
struct SyscallFaultState {
    int fail_open_after = -1;               //!< Zero-based open() call index to fail (-1 disables).
    int open_errno = EACCES;                //!< Errno value injected when open() fails.
    int fail_write_after = -1;              //!< Zero-based write() call index to fail (-1 disables).
    int write_errno = ENOSPC;               //!< Errno value injected when write() fails.
    std::size_t max_write_chunk = 0;        //!< Maximum bytes written per write() call (0 = unlimited).
    bool inject_eintr_on_write = false;     //!< Inject a transient EINTR on the first write() call.
    int fail_fsync_after = -1;              //!< Zero-based fsync() call index to fail (-1 disables).
    int fsync_errno = EIO;                  //!< Errno value injected when fsync() fails.
    int fail_close_after = -1;              //!< Zero-based close() call index to fail (-1 disables).
    int close_errno = EIO;                  //!< Errno value injected when close() fails.
    int fail_rename_after = -1;             //!< Zero-based rename() call index to fail (-1 disables).
    int rename_errno = EXDEV;               //!< Errno value injected when rename() fails.

    int open_calls = 0;                     //!< Total open() invocations recorded.
    int write_calls = 0;                    //!< Total write() invocations recorded.
    int fsync_calls = 0;                    //!< Total fsync() invocations recorded.
    int close_calls = 0;                    //!< Total close() invocations recorded.
    int rename_calls = 0;                   //!< Total rename() invocations recorded.
    int unlink_calls = 0;                   //!< Total unlink() invocations recorded.
    int first_open_flags = 0;               //!< Flags passed to the first open() call.
    unsigned int first_open_mode = 0;       //!< Mode bits passed to the first open() call.
    std::vector<std::string> call_sequence; //!< Ordered trace of syscall names invoked during the operation.
};

SyscallFaultState* g_fault_state = nullptr;

//! Fault-injecting open() shim that records flags/mode and optionally fails with configured errno.
int fault_open(const char* path, int flags, unsigned int mode) {
    auto* st = g_fault_state;
    const int idx = st->open_calls++;
    if (idx == 0) {
        st->first_open_flags = flags;
        st->first_open_mode = mode;
        st->call_sequence.push_back("open_tmp");
    } else {
        st->call_sequence.push_back("open_dir");
    }
    if (st->fail_open_after >= 0 && idx == st->fail_open_after) {
        errno = st->open_errno;
        return -1;
    }
    return ::open(path, flags, static_cast<mode_t>(mode));
}

//! Fault-injecting write() shim supporting partial writes, EINTR injection, and configured failures.
ssize_t fault_write(int fd, const void* buf, std::size_t count) {
    auto* st = g_fault_state;
    const int idx = st->write_calls++;
    st->call_sequence.push_back("write");
    if (st->inject_eintr_on_write && idx == 0) {
        errno = EINTR;
        return -1;
    }
    if (st->fail_write_after >= 0 && idx == st->fail_write_after) {
        errno = st->write_errno;
        return -1;
    }
    const std::size_t n = (st->max_write_chunk > 0) ? std::min(count, st->max_write_chunk) : count;
    return ::write(fd, buf, n);
}

//! Fault-injecting fsync() shim recording file and directory sync calls.
int fault_fsync(int fd) {
    auto* st = g_fault_state;
    const int idx = st->fsync_calls++;
    st->call_sequence.push_back(idx == 0 ? "fsync_file" : "fsync_dir");
    if (st->fail_fsync_after >= 0 && idx == st->fail_fsync_after) {
        errno = st->fsync_errno;
        return -1;
    }
    return ::fsync(fd);
}

//! Fault-injecting close() shim that closes the underlying fd before returning a simulated error.
int fault_close(int fd) {
    auto* st = g_fault_state;
    const int idx = st->close_calls++;
    st->call_sequence.push_back(idx == 0 ? "close_file" : "close_dir");
    if (st->fail_close_after >= 0 && idx == st->fail_close_after) {
        // Still close the real fd to avoid leaking descriptors in the test process, then report failure.
        (void)::close(fd);
        errno = st->close_errno;
        return -1;
    }
    return ::close(fd);
}

//! Fault-injecting rename() shim for testing atomic replacement failure paths.
int fault_rename(const char* oldpath, const char* newpath) {
    auto* st = g_fault_state;
    const int idx = st->rename_calls++;
    st->call_sequence.push_back("rename");
    if (st->fail_rename_after >= 0 && idx == st->fail_rename_after) {
        errno = st->rename_errno;
        return -1;
    }
    return ::rename(oldpath, newpath);
}

//! Recording unlink() shim tracking temporary staging file cleanups.
int fault_unlink(const char* path) {
    auto* st = g_fault_state;
    st->unlink_calls++;
    st->call_sequence.push_back("unlink");
    return ::unlink(path);
}

//! Assemble a PosixFileOps dispatch table wired to the fault-injecting syscall shims.
vault_crypto::detail::PosixFileOps make_fault_ops() {
    return vault_crypto::detail::PosixFileOps{
        &fault_open,
        &fault_write,
        &fault_fsync,
        &fault_close,
        &fault_rename,
        &fault_unlink
    };
}

//! Count leftover temporary staging files containing ".tmp." in the given directory.
std::size_t count_tmp_files(const std::filesystem::path& dir) {
    std::size_t n = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (entry.path().filename().string().find(".tmp.") != std::string::npos) {
            ++n;
        }
    }
    return n;
}

} // namespace

//! Verify that write_secret_file_0600 enforces 0600 at open(), retries partial/EINTR writes, and fsyncs file and parent dir.
TEST(VaultCrypto, WriteSecretFile0600AtomicPermissionsAndDurability) {
    TempDir dir;
    const auto target = dir.file("master.secret");
    const std::string payload = "TOP_SECRET_KEY_MATERIAL_1234567890";

    // Temporarily set permissive umask (0000) to prove 0600 is enforced at open() time, not via umask/chmod
    const mode_t old_umask = ::umask(0000);
    struct UmaskRestore {
        mode_t prev;
        ~UmaskRestore() { ::umask(prev); }
    } umask_guard{old_umask};

    SyscallFaultState st;
    st.max_write_chunk = 5;         // Force multiple partial writes
    st.inject_eintr_on_write = true; // Force EINTR retry handling
    g_fault_state = &st;

    vault_crypto::detail::write_secret_file_0600_posix(target, payload, make_fault_ops());
    g_fault_state = nullptr;

    // Verify open() created with O_CREAT | O_EXCL | O_WRONLY and mode 0600 directly
    EXPECT_EQ(st.first_open_flags & (O_CREAT | O_EXCL | O_WRONLY), (O_CREAT | O_EXCL | O_WRONLY));
    EXPECT_EQ(st.first_open_mode, 0600u);

    // Verify exact durability ordering: open_tmp -> write(s) -> fsync_file -> close_file -> rename -> open_dir -> fsync_dir -> close_dir
    ASSERT_GE(st.call_sequence.size(), 8u);
    EXPECT_EQ(st.call_sequence.front(), "open_tmp");
    EXPECT_EQ(st.fsync_calls, 2);
    EXPECT_EQ(st.rename_calls, 1);
    EXPECT_EQ(st.unlink_calls, 0);
    EXPECT_GT(st.write_calls, 2);
    const auto n = st.call_sequence.size();
    EXPECT_EQ(st.call_sequence[n - 6], "fsync_file");
    EXPECT_EQ(st.call_sequence[n - 5], "close_file");
    EXPECT_EQ(st.call_sequence[n - 4], "rename");
    EXPECT_EQ(st.call_sequence[n - 3], "open_dir");
    EXPECT_EQ(st.call_sequence[n - 2], "fsync_dir");
    EXPECT_EQ(st.call_sequence[n - 1], "close_dir");

    // Verify on-disk permissions are exactly 0600 and content matches byte-for-byte
    struct stat sb{};
    ASSERT_EQ(::stat(target.c_str(), &sb), 0);
    EXPECT_EQ(sb.st_mode & 0777, 0600);
    EXPECT_EQ(count_tmp_files(dir.path()), 0u);

    const auto disk_bytes = vault_crypto::read_bytes_from_file(target.string());
    EXPECT_EQ(std::string(disk_bytes.begin(), disk_bytes.end()), payload);
}

//! Verify that every POSIX syscall failure path preserves errno, unlinks temp files, and leaves the target intact.
TEST(VaultCrypto, WriteSecretFile0600SimulatedSyscallFailures) {
    TempDir dir;
    const auto target = dir.file("protected.secret");
    vault_crypto::write_secret_file_0600(target, "ORIGINAL_CONTENT");

    auto read_target = [&]() {
        const auto bytes = vault_crypto::read_bytes_from_file(target.string());
        return std::string(bytes.begin(), bytes.end());
    };

    // 1. open(tmp) failure -> reports EACCES, leaves target untouched and zero temp files
    {
        SyscallFaultState st;
        st.fail_open_after = 0;
        st.open_errno = EACCES;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "NEW_DATA", make_fault_ops());
            FAIL() << "Expected open failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("open(O_CREAT|O_EXCL, 0600)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EACCES)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(read_target(), "ORIGINAL_CONTENT");
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 2. write() failure mid-stream -> reports ENOSPC (not clobbered by close/unlink), unlinks temp file
    {
        SyscallFaultState st;
        st.max_write_chunk = 3;
        st.fail_write_after = 1;
        st.write_errno = ENOSPC;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "NEW_DATA_PAYLOAD", make_fault_ops());
            FAIL() << "Expected write failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("write"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(ENOSPC)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(read_target(), "ORIGINAL_CONTENT");
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 3. fsync(file) failure -> reports EIO (not clobbered), unlinks temp file, target untouched
    {
        SyscallFaultState st;
        st.fail_fsync_after = 0;
        st.fsync_errno = EIO;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "NEW_DATA", make_fault_ops());
            FAIL() << "Expected fsync(file) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("fsync(file)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EIO)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(read_target(), "ORIGINAL_CONTENT");
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 4. close(file) failure -> reports EIO, unlinks temp file, target untouched
    {
        SyscallFaultState st;
        st.fail_close_after = 0;
        st.close_errno = EIO;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "NEW_DATA", make_fault_ops());
            FAIL() << "Expected close(file) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("close(file)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EIO)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(read_target(), "ORIGINAL_CONTENT");
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 5. rename() failure -> reports EXDEV, unlinks temp file, target untouched
    {
        SyscallFaultState st;
        st.fail_rename_after = 0;
        st.rename_errno = EXDEV;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "NEW_DATA", make_fault_ops());
            FAIL() << "Expected rename failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("rename"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EXDEV)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(read_target(), "ORIGINAL_CONTENT");
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 6. open(parent_dir) failure after rename -> reports EACCES
    {
        SyscallFaultState st;
        st.fail_open_after = 1;
        st.open_errno = EACCES;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "UPDATED_V1", make_fault_ops());
            FAIL() << "Expected open(parent_dir) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("open(parent_dir)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EACCES)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 7. fsync(parent_dir) failure -> reports EIO (not clobbered by close(dir_fd))
    {
        SyscallFaultState st;
        st.fail_fsync_after = 1;
        st.fsync_errno = EIO;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "UPDATED_V2", make_fault_ops());
            FAIL() << "Expected fsync(parent_dir) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("fsync(parent_dir)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EIO)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.close_calls, 2);
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 8. close(parent_dir) failure -> reports EIO
    {
        SyscallFaultState st;
        st.fail_close_after = 1;
        st.close_errno = EIO;
        g_fault_state = &st;
        try {
            vault_crypto::detail::write_secret_file_0600_posix(target, "UPDATED_V3", make_fault_ops());
            FAIL() << "Expected close(parent_dir) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("close(parent_dir)"), std::string::npos);
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EIO)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }
}
#endif

//
// CsvStreamParser Bounds, TOK_ Hardening, SecureString Wipe & Atomic Staging
//

//! Verify that CsvStreamParser enforces field size, total record size, and column count memory limits.
TEST(Tokenizer, CsvStreamParserEnforcesMemoryBounds) {
    // 1. Field size limit: exact limit succeeds, limit + 1 throws FieldSizeLimitExceeded
    {
        vault_token::CsvParserLimits limits;
        limits.max_field_bytes = 16;
        limits.max_record_bytes = 256;
        limits.max_columns = 16;

        vault_token::CsvStreamParser ok_parser(limits);
        std::vector<std::vector<std::string>> rows;
        auto cb = [&](const std::vector<std::string>& fields, std::size_t, std::size_t) {
            rows.push_back(fields);
        };
        const std::string exact_field(16, 'A');
        ok_parser.feed("\"" + exact_field + "\",ok\n", cb);
        ok_parser.finish(cb);
        ASSERT_EQ(rows.size(), 1u);
        EXPECT_EQ(rows[0][0], exact_field);

        vault_token::CsvStreamParser bad_parser(limits);
        const std::string oversized_field(17, 'B');
        try {
            bad_parser.feed("\"" + oversized_field + "\",ok\n", cb);
            FAIL() << "Expected FieldSizeLimitExceeded";
        } catch (const vault_token::CsvParseException& e) {
            EXPECT_EQ(e.code(), vault_token::ParseError::FieldSizeLimitExceeded);
        }
    }

    // 2. Record size limit: sum of fields within limit passes; exceeding total limit throws RecordSizeLimitExceeded
    {
        vault_token::CsvParserLimits limits;
        limits.max_field_bytes = 32;
        limits.max_record_bytes = 40;
        limits.max_columns = 16;

        vault_token::CsvStreamParser bad_parser(limits);
        std::vector<std::vector<std::string>> rows;
        auto cb = [&](const std::vector<std::string>& fields, std::size_t, std::size_t) {
            rows.push_back(fields);
        };
        const std::string f1(25, 'X');
        const std::string f2(25, 'Y'); // 25 + 25 = 50 > max_record_bytes (40)
        try {
            bad_parser.feed(f1 + "," + f2 + "\n", cb);
            FAIL() << "Expected RecordSizeLimitExceeded";
        } catch (const vault_token::CsvParseException& e) {
            EXPECT_EQ(e.code(), vault_token::ParseError::RecordSizeLimitExceeded);
        }
    }

    // 3. Column count limit
    {
        vault_token::CsvParserLimits limits;
        limits.max_field_bytes = 64;
        limits.max_record_bytes = 512;
        limits.max_columns = 3;

        vault_token::CsvStreamParser bad_parser(limits);
        auto cb = [&](const std::vector<std::string>&, std::size_t, std::size_t) {};
        try {
            bad_parser.feed("c1,c2,c3,c4\n", cb);
            FAIL() << "Expected ColumnCountLimitExceeded";
        } catch (const vault_token::CsvParseException& e) {
            EXPECT_EQ(e.code(), vault_token::ParseError::ColumnCountLimitExceeded);
        }
    }
}

//! Verify that spoofed or unissued "TOK_..." strings are tokenized rather than passed through, while issued tokens stay idempotent.
TEST(Tokenizer, RejectsSpoofedAndUnknownTokPrefixBypass) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("tok_guard.kek"));
    vault_token::TokenVault vault(dir.file("tok_guard_tokens.enc"), kms);

    // 1. Spoofed non-token strings starting with "TOK_" must NOT pass through
    const std::string spoof1 = "TOK_CompanyName";
    const std::string spoof2 = "TOK_1234";
    const std::string spoof_upper = "TOK_0123456789ABCDEF0123456789ABCDEF";
    // Valid 36-char format ("TOK_" + 32 lowercase hex), but NEVER issued by this vault
    const std::string spoof_unissued = "TOK_deadbeefcafebabe0123456789abcdef";

    EXPECT_FALSE(vault_token::is_valid_token_format(spoof1));
    EXPECT_FALSE(vault_token::is_valid_token_format(spoof2));
    EXPECT_FALSE(vault_token::is_valid_token_format(spoof_upper));
    EXPECT_TRUE(vault_token::is_valid_token_format(spoof_unissued));

    const std::string out1 = vault.tokenize(spoof1);
    const std::string out2 = vault.tokenize(spoof2);
    const std::string out_upper = vault.tokenize(spoof_upper);
    const std::string out_unissued = vault.tokenize(spoof_unissued);

    EXPECT_NE(out1, spoof1);
    EXPECT_NE(out2, spoof2);
    EXPECT_NE(out_upper, spoof_upper);
    EXPECT_NE(out_unissued, spoof_unissued);

    EXPECT_TRUE(vault_token::is_valid_token_format(out1));
    EXPECT_TRUE(vault_token::is_valid_token_format(out2));
    EXPECT_TRUE(vault_token::is_valid_token_format(out_upper));
    EXPECT_TRUE(vault_token::is_valid_token_format(out_unissued));

    // Original spoofed inputs must be recoverable via detokenize()
    EXPECT_EQ(vault.detokenize(out1), spoof1);
    EXPECT_EQ(vault.detokenize(out_unissued), spoof_unissued);

    // Legitimately issued token MUST pass through idempotently
    EXPECT_EQ(vault.tokenize(out1), out1);
    EXPECT_EQ(vault.tokenize(out_unissued), out_unissued);

    // CSV streaming path must likewise tokenize spoofed "TOK_..." fields
    const std::string csv_in =
        "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
        "TX_SPOOF,2026-11-23T02:00:00Z,TOK_CompanyName,TOK_deadbeefcafebabe0123456789abcdef," +
        out1 + ",41.10.20.30,500.00,Carrefour\n";
    std::istringstream in(csv_in);
    std::ostringstream out;
    vault.sanitize_csv_stream(in, out);
    const std::string csv_out = out.str();
    EXPECT_EQ(csv_out.find("TOK_CompanyName"), std::string::npos);
    EXPECT_EQ(csv_out.find(spoof_unissued), std::string::npos);
    EXPECT_NE(csv_out.find(out1), std::string::npos);
}

namespace {

/*!
    Mock KeyManagementProvider whose wrap_dek_hex() always throws.
    Used to verify that TokenVault::flush() cleanses plaintext buffers
    via SecureString destructors even when KMS wrapping fails mid-flush.
*/
class FailingWrapKmsProvider final : public vault_kms::KeyManagementProvider {
public:
    FailingWrapKmsProvider() : master_(vault_crypto::generate_key()) {}

    [[nodiscard]] std::string wrap_dek_hex(const vault_crypto::SecretKey&) const override {
        throw std::runtime_error("simulated KMS wrap failure");
    }

    [[nodiscard]] vault_crypto::SecretKey unwrap_dek_hex(const std::string&) const override {
        throw std::runtime_error("unexpected unwrap call");
    }

    [[nodiscard]] std::string hmac_index_hex(std::string_view) const override { return ""; }
    [[nodiscard]] std::string hmac_audit_hex(std::string_view) const override { return ""; }

    [[nodiscard]] std::array<uint8_t, 32> derive_tokenizer_pepper() const override {
        return vault_crypto::derive_subkey(master_, "test:fail_wrap:v1").bytes;
    }

    [[nodiscard]] bool can_rotate_master_kek_in_app() const override { return false; }
    void rotate_master_kek(const vault_crypto::SecretKey&) override {}
    [[nodiscard]] std::string backend_description() const override { return "Test-FailingWrap"; }

private:
    vault_crypto::SecretKey master_; //!< Ephemeral key used only for tokenizer pepper derivation.
};

std::atomic<std::size_t> g_wipe_events{0};
std::atomic<std::size_t> g_max_wiped_len{0};
std::atomic<bool> g_all_bytes_zeroed{true};

//! Observer callback invoked after SecureString memory cleansing to verify full zeroization and wiped length.
void secure_string_wipe_hook(const char* data, std::size_t len) {
    if (!data || len == 0) return;
    g_wipe_events.fetch_add(1, std::memory_order_relaxed);
    std::size_t prev_max = g_max_wiped_len.load(std::memory_order_relaxed);
    while (len > prev_max && !g_max_wiped_len.compare_exchange_weak(
               prev_max, len, std::memory_order_relaxed)) {}
    for (std::size_t i = 0; i < len; ++i) {
        if (data[i] != '\0') {
            g_all_bytes_zeroed.store(false, std::memory_order_relaxed);
            break;
        }
    }
}

#ifdef _WIN32
//! Assert that a Windows file has a protected DACL granting access exclusively to the current user and LocalSystem.
void verify_windows_owner_only_dacl(const std::filesystem::path& target) {
    HANDLE raw_token = nullptr;
    ASSERT_TRUE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token));
    DWORD len = 0;
    GetTokenInformation(raw_token, TokenUser, nullptr, 0, &len);
    std::vector<uint8_t> tu_buf(len);
    ASSERT_TRUE(GetTokenInformation(raw_token, TokenUser, tu_buf.data(), len, &len));
    CloseHandle(raw_token);
    const PSID user_sid = reinterpret_cast<const TOKEN_USER*>(tu_buf.data())->User.Sid;

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> sys_sid_buf{};
    DWORD sys_len = static_cast<DWORD>(sys_sid_buf.size());
    const PSID sys_sid = reinterpret_cast<PSID>(sys_sid_buf.data());
    ASSERT_TRUE(CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_sid, &sys_len));

    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD rc = GetNamedSecurityInfoW(
        target.c_str(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        &dacl,
        nullptr,
        &sd);
    ASSERT_EQ(rc, ERROR_SUCCESS);
    ASSERT_NE(sd, nullptr);
    ASSERT_NE(dacl, nullptr);

    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    ASSERT_TRUE(GetSecurityDescriptorControl(sd, &ctrl, &rev));
    EXPECT_NE(ctrl & SE_DACL_PROTECTED, 0u);

    ACL_SIZE_INFORMATION acl_info{};
    ASSERT_TRUE(GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation));
    EXPECT_EQ(acl_info.AceCount, 2u);

    bool saw_user = false;
    bool saw_system = false;
    for (DWORD i = 0; i < acl_info.AceCount; ++i) {
        LPVOID raw_ace = nullptr;
        ASSERT_TRUE(GetAce(dacl, i, &raw_ace));
        auto* hdr = reinterpret_cast<ACE_HEADER*>(raw_ace);
        EXPECT_EQ(hdr->AceType, ACCESS_ALLOWED_ACE_TYPE);
        auto* allow_ace = reinterpret_cast<ACCESS_ALLOWED_ACE*>(raw_ace);
        PSID ace_sid = reinterpret_cast<PSID>(&allow_ace->SidStart);
        if (EqualSid(ace_sid, user_sid)) {
            saw_user = true;
        } else if (EqualSid(ace_sid, sys_sid)) {
            saw_system = true;
        } else {
            ADD_FAILURE() << "Unexpected SID present in protected secret file DACL";
        }
    }
    EXPECT_TRUE(saw_user);
    EXPECT_TRUE(saw_system);

    LocalFree(sd);
}
#endif

} // namespace

//! Verify that SecureString zeroes all plaintext bytes when TokenVault::flush() throws during KMS wrap.
TEST(Tokenizer, SecureStringCleansesPlaintextOnFlushException) {
    TempDir dir;
    auto kms = std::make_shared<FailingWrapKmsProvider>();
    vault_token::TokenVault vault(dir.file("fail_flush_tokens.enc"), kms);

    (void)vault.tokenize("Highly Sensitive Customer PII");
    ASSERT_EQ(vault.size(), 1u);

    g_wipe_events.store(0, std::memory_order_relaxed);
    g_all_bytes_zeroed.store(true, std::memory_order_relaxed);
    vault_crypto::detail::set_secure_string_wipe_observer_for_test(&secure_string_wipe_hook);
    struct ObserverReset {
        ~ObserverReset() { vault_crypto::detail::set_secure_string_wipe_observer_for_test(nullptr); }
    } reset_guard;

    EXPECT_THROW(vault.flush(), std::runtime_error);
    EXPECT_GT(g_wipe_events.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(g_all_bytes_zeroed.load(std::memory_order_relaxed));
}

//! Verify that atomic BVL3 file decryption succeeds on valid streams and deletes staging files on mid-stream tamper.
TEST(VaultCrypto, Bvl3AtomicFileDecryptionDeletesTempOnMidStreamFailure) {
    TempDir dir;
    const auto dek = vault_crypto::generate_key();
    std::string multi_frame_plain;
    multi_frame_plain.reserve(150 * 1024);
    for (int i = 0; i < 3000; ++i) {
        multi_frame_plain += "TXN_" + std::to_string(i) + ",TOK_00112233445566778899aabbccddeeff,250.00\n";
    }

    std::stringstream enc_ss(std::ios::in | std::ios::out | std::ios::binary);
    std::istringstream src_ss(multi_frame_plain, std::ios::binary);
    const std::size_t total_len =
        vault_crypto::encrypt_stream_bvl3(src_ss, enc_ss, dek, "atomic_test.enc");
    const std::string valid_ct = enc_ss.str();
    ASSERT_EQ(valid_ct.size(), total_len);
    ASSERT_GE(total_len, vault_crypto::BVL3_HEADER_LEN + 3 * vault_crypto::BVL3_FRAME_BYTES);

    // 1. Valid multi-frame stream produces exact output at final path with no lingering temp files
    const auto out_ok = dir.file("valid_out.csv");
    {
        std::istringstream in_ok(valid_ct, std::ios::binary);
        vault_crypto::decrypt_stream_to_file_atomic(in_ok, total_len, dek, "atomic_test.enc", out_ok);
    }
    ASSERT_TRUE(std::filesystem::exists(out_ok));
    const auto disk_ok = vault_crypto::read_bytes_from_file(out_ok.string());
    EXPECT_EQ(std::string(disk_ok.begin(), disk_ok.end()), multi_frame_plain);

    // 2. Corrupt the LAST frame so frame 0 succeeds and emits data, then final frame fails auth
    std::string tampered = valid_ct;
    tampered[tampered.size() - 25] ^= 0x55;
    const auto out_bad = dir.file("tampered_out.csv");
    {
        std::istringstream in_bad(tampered, std::ios::binary);
        EXPECT_THROW(
            vault_crypto::decrypt_stream_to_file_atomic(in_bad, tampered.size(), dek, "atomic_test.enc", out_bad),
            std::runtime_error);
    }
    EXPECT_FALSE(std::filesystem::exists(out_bad));

    std::size_t temp_leftovers = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir.path())) {
        const std::string fname = entry.path().filename().string();
        if (fname.find(".tmp.") != std::string::npos || fname.find(".decrypt.") != std::string::npos) {
            ++temp_leftovers;
        }
    }
    EXPECT_EQ(temp_leftovers, 0u);
}

//! Verify that streaming CSV sanitization and rehydration cleanse the full allocated row_buf capacity after a large row.
TEST(Tokenizer, StreamingCsvRowBufCleansesFullCapacityAfterLargeThenSmallRow) {
    TempDir dir;
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.file("rowbuf.kek"));
    vault_token::TokenVault vault(dir.file("rowbuf_tokens.enc"), kms);

    // Row 1 forces row_buf capacity well above 2 KiB; Row 2 is short (~110 bytes).
    const std::string huge_merchant(2048, 'M');
    const std::string csv_in =
        "tx_id,timestamp,customer_name,national_id,iban,source_ip,amount_egp,merchant\n"
        "TX_LARGE,2026-11-23T03:00:00Z,Ahmed Hassan,30108110101000,EG380019000500000000263181000,41.10.20.30,500.00," +
        huge_merchant + "\n"
        "TX_SMALL,2026-11-23T03:01:00Z,Mona El-Sayed,29901010102222,EG380019000500000000263181001,10.0.0.5,99.00,Cafe\n";

    std::string sanitized;
    {
        g_wipe_events.store(0, std::memory_order_relaxed);
        g_max_wiped_len.store(0, std::memory_order_relaxed);
        g_all_bytes_zeroed.store(true, std::memory_order_relaxed);
        vault_crypto::detail::set_secure_string_wipe_observer_for_test(&secure_string_wipe_hook);
        struct ObserverReset {
            ~ObserverReset() { vault_crypto::detail::set_secure_string_wipe_observer_for_test(nullptr); }
        } reset_guard;

        std::istringstream in(csv_in);
        std::ostringstream out;
        vault.sanitize_csv_stream(in, out);
        sanitized = out.str();

        // row_buf.cleanse() & ~SecureString() must have wiped >= 2048 bytes (full allocated capacity,
        // NOT merely the ~110-byte length of the second small row) and zeroed every byte.
        EXPECT_GT(g_wipe_events.load(std::memory_order_relaxed), 0u);
        EXPECT_GE(g_max_wiped_len.load(std::memory_order_relaxed), 2048u);
        EXPECT_TRUE(g_all_bytes_zeroed.load(std::memory_order_relaxed));
    }

    // Same verification for rehydrate_csv_stream() after a large row followed by a small row.
    {
        g_wipe_events.store(0, std::memory_order_relaxed);
        g_max_wiped_len.store(0, std::memory_order_relaxed);
        g_all_bytes_zeroed.store(true, std::memory_order_relaxed);
        vault_crypto::detail::set_secure_string_wipe_observer_for_test(&secure_string_wipe_hook);
        struct ObserverReset {
            ~ObserverReset() { vault_crypto::detail::set_secure_string_wipe_observer_for_test(nullptr); }
        } reset_guard;

        std::istringstream in(sanitized);
        std::ostringstream out;
        vault.rehydrate_csv_stream(in, out);

        EXPECT_GT(g_wipe_events.load(std::memory_order_relaxed), 0u);
        EXPECT_GE(g_max_wiped_len.load(std::memory_order_relaxed), 2048u);
        EXPECT_TRUE(g_all_bytes_zeroed.load(std::memory_order_relaxed));
        EXPECT_NE(out.str().find(huge_merchant), std::string::npos);
        EXPECT_NE(out.str().find("Mona El-Sayed"), std::string::npos);
    }
}

#ifndef _WIN32
//! Verify POSIX 0600 staging permissions, partial-write retries, and temp cleanup on syscall/auth failures during BVL3 decryption.
TEST(VaultCrypto, Bvl3AtomicFileDecryptionPermissionsAndSyscallFailures) {
    TempDir dir;
    const auto dek = vault_crypto::generate_key();
    std::string plain_payload;
    plain_payload.reserve(100 * 1024);
    for (int i = 0; i < 2000; ++i) {
        plain_payload += "ROW_" + std::to_string(i) + ",TOK_00112233445566778899aabbccddeeff,123.45\n";
    }

    std::stringstream enc_ss(std::ios::in | std::ios::out | std::ios::binary);
    std::istringstream src_ss(plain_payload, std::ios::binary);
    const std::size_t total_len =
        vault_crypto::encrypt_stream_bvl3(src_ss, enc_ss, dek, "perm_test.enc");
    const std::string valid_ct = enc_ss.str();

    // 1. Permissive umask(0000) must NOT loosen 0600 creation mode on staging/final file
    const mode_t old_umask = ::umask(0000);
    struct UmaskRestore {
        mode_t prev;
        ~UmaskRestore() { ::umask(prev); }
    } umask_guard{old_umask};

    const auto target = dir.file("staged_secret.csv");
    {
        SyscallFaultState st;
        st.max_write_chunk = 512; // Force partial write retries across frames
        g_fault_state = &st;

        std::istringstream in_ok(valid_ct, std::ios::binary);
        vault_crypto::detail::decrypt_stream_to_file_atomic_posix(
            in_ok, total_len, dek, "perm_test.enc", target, make_fault_ops());
        g_fault_state = nullptr;

        EXPECT_EQ(st.first_open_flags & (O_CREAT | O_EXCL | O_WRONLY), (O_CREAT | O_EXCL | O_WRONLY));
        EXPECT_EQ(st.first_open_mode, 0600u);
        EXPECT_EQ(st.fsync_calls, 2);
        EXPECT_EQ(st.rename_calls, 1);
        EXPECT_EQ(st.unlink_calls, 0);

        struct stat sb{};
        ASSERT_EQ(::stat(target.c_str(), &sb), 0);
        EXPECT_EQ(sb.st_mode & 0777, 0600);
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 2. open(tmp) failure -> throws with EACCES, leaves existing target intact
    {
        SyscallFaultState st;
        st.fail_open_after = 0;
        st.open_errno = EACCES;
        g_fault_state = &st;

        std::istringstream in(valid_ct, std::ios::binary);
        try {
            vault_crypto::detail::decrypt_stream_to_file_atomic_posix(
                in, total_len, dek, "perm_test.enc", target, make_fault_ops());
            FAIL() << "Expected open(tmp) failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(EACCES)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
    }

    // 3. write() failure mid-stream -> throws with ENOSPC (not clobbered), unlinks staging file, target untouched
    {
        SyscallFaultState st;
        st.max_write_chunk = 1024;
        st.fail_write_after = 1;
        st.write_errno = ENOSPC;
        g_fault_state = &st;

        std::istringstream in(valid_ct, std::ios::binary);
        try {
            vault_crypto::detail::decrypt_stream_to_file_atomic_posix(
                in, total_len, dek, "perm_test.enc", target, make_fault_ops());
            FAIL() << "Expected write() failure";
        } catch (const std::runtime_error& e) {
            EXPECT_NE(std::string(e.what()).find("errno=" + std::to_string(ENOSPC)), std::string::npos);
        }
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(st.rename_calls, 0);
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
        const auto disk = vault_crypto::read_bytes_from_file(target.string());
        EXPECT_EQ(std::string(disk.begin(), disk.end()), plain_payload);
    }

    // 4. Mid-stream authentication failure -> unlinks staging file, target untouched
    {
        std::string tampered = valid_ct;
        tampered[tampered.size() - 25] ^= 0x3C;
        SyscallFaultState st;
        g_fault_state = &st;

        std::istringstream in(tampered, std::ios::binary);
        EXPECT_THROW(
            vault_crypto::detail::decrypt_stream_to_file_atomic_posix(
                in, tampered.size(), dek, "perm_test.enc", target, make_fault_ops()),
            std::runtime_error);
        g_fault_state = nullptr;
        EXPECT_EQ(st.unlink_calls, 1);
        EXPECT_EQ(st.rename_calls, 0);
        EXPECT_EQ(count_tmp_files(dir.path()), 0u);
        const auto disk = vault_crypto::read_bytes_from_file(target.string());
        EXPECT_EQ(std::string(disk.begin(), disk.end()), plain_payload);
    }
}
#endif

#ifdef _WIN32
//! Verify that write_secret_file_0600 applies a protected owner-and-SYSTEM-only DACL on Windows.
TEST(VaultCrypto, WriteSecretFile0600EnforcesWindowsOwnerOnlyDacl) {
    TempDir dir;
    const auto target = dir.file("win_owner_only.secret");
    vault_crypto::write_secret_file_0600(target, "WINDOWS_DACL_PROTECTED_SECRET");
    verify_windows_owner_only_dacl(target);
}

//! Verify that decrypt_stream_to_file_atomic applies a protected owner-and-SYSTEM-only DACL on Windows.
TEST(VaultCrypto, Bvl3AtomicFileDecryptionEnforcesWindowsOwnerOnlyDacl) {
    TempDir dir;
    const auto dek = vault_crypto::generate_key();
    const std::string plain = "TX1,TOK_00112233445566778899aabbccddeeff,100.00\n";
    std::stringstream enc_ss(std::ios::in | std::ios::out | std::ios::binary);
    std::istringstream src_ss(plain, std::ios::binary);
    const std::size_t total_len =
        vault_crypto::encrypt_stream_bvl3(src_ss, enc_ss, dek, "win_dacl.enc");

    const auto target = dir.file("win_decrypted_secret.csv");
    std::istringstream in_ss(enc_ss.str(), std::ios::binary);
    vault_crypto::decrypt_stream_to_file_atomic(in_ss, total_len, dek, "win_dacl.enc", target);
    verify_windows_owner_only_dacl(target);
}
#endif

namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

//! Generate an ephemeral ECDSA P-256 private key for test TLS certificates.
EvpPkeyPtr generate_ec_p256_key() {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> pctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &EVP_PKEY_CTX_free);
    if (!pctx || EVP_PKEY_keygen_init(pctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx.get(), NID_X9_62_prime256v1) <= 0) {
        throw std::runtime_error("test: failed initializing EC P-256 keygen");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw) <= 0 || !raw) {
        throw std::runtime_error("test: failed generating EC P-256 key");
    }
    return EvpPkeyPtr(raw, &EVP_PKEY_free);
}

//! Attach an X.509v3 extension (such as basicConstraints, keyUsage, or SAN) to a certificate.
void add_x509_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), &X509_EXTENSION_free);
    if (!ext || X509_add_ext(cert, ext.get(), -1) != 1) {
        throw std::runtime_error("test: failed adding X509 extension");
    }
}

//! Write an X.509 certificate to disk in PEM format.
void write_pem_cert(const std::filesystem::path& path, X509* cert) {
    BioPtr bio(BIO_new_file(path.string().c_str(), "wb"), &BIO_free);
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw std::runtime_error("test: failed writing cert PEM");
    }
}

//! Write an unencrypted EVP_PKEY private key to disk in PEM format.
void write_pem_key(const std::filesystem::path& path, EVP_PKEY* key) {
    BioPtr bio(BIO_new_file(path.string().c_str(), "wb"), &BIO_free);
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("test: failed writing key PEM");
    }
}

//! Paths to the generated test CA certificate and CA-signed server certificate/key pair.
struct TestTlsPki {
    std::filesystem::path ca_cert_path;     //!< PEM path of the self-signed test CA certificate.
    std::filesystem::path server_cert_path; //!< PEM path of the CA-signed leaf server certificate.
    std::filesystem::path server_key_path;  //!< PEM path of the leaf server EC P-256 private key.
};

/*!
    Generate a minimal two-tier test PKI (EC P-256 CA + CA-signed server leaf
    certificate with custom CN and Subject Alternative Name) written as PEM
    files under the provided TempDir.
*/
TestTlsPki create_test_tls_pki(const TempDir& dir,
                               const std::string& prefix,
                               const std::string& common_name,
                               const std::string& san_ext_value) {
    auto ca_key = generate_ec_p256_key();
    X509Ptr ca_cert(X509_new(), &X509_free);
    X509_set_version(ca_cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(ca_cert.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(ca_cert.get()), 3600);
    X509_set_pubkey(ca_cert.get(), ca_key.get());
    X509_NAME* ca_name = X509_get_subject_name(ca_cert.get());
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("BlindVault Test CA"), -1, -1, 0);
    X509_set_issuer_name(ca_cert.get(), ca_name);
    add_x509_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE");
    add_x509_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    if (X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
        throw std::runtime_error("test: failed signing CA cert");
    }

    auto srv_key = generate_ec_p256_key();
    X509Ptr srv_cert(X509_new(), &X509_free);
    X509_set_version(srv_cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(srv_cert.get()), 2);
    X509_gmtime_adj(X509_getm_notBefore(srv_cert.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(srv_cert.get()), 3600);
    X509_set_pubkey(srv_cert.get(), srv_key.get());
    X509_NAME* srv_name = X509_get_subject_name(srv_cert.get());
    X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0);
    X509_set_issuer_name(srv_cert.get(), ca_name);
    add_x509_ext(srv_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_x509_ext(srv_cert.get(), ca_cert.get(), NID_subject_alt_name, san_ext_value.c_str());
    if (X509_sign(srv_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
        throw std::runtime_error("test: failed signing server cert");
    }

    TestTlsPki out{
        dir.file(prefix + "_ca.pem"),
        dir.file(prefix + "_srv.pem"),
        dir.file(prefix + "_srv.key")
    };
    write_pem_cert(out.ca_cert_path, ca_cert.get());
    write_pem_cert(out.server_cert_path, srv_cert.get());
    write_pem_key(out.server_key_path, srv_key.get());
    return out;
}

/*!
    Single-threaded loopback HTTPS test server serving a fixed JSON response
    for up to max_conns TLS connections. Used to verify strict TLS hostname
    and IP SAN verification in S3MultiBucketShardBackend and ControlClient.
*/
class OneShotTlsHttpServer {
public:
    OneShotTlsHttpServer(const std::filesystem::path& cert_path,
                         const std::filesystem::path& key_path,
                         std::string response_body,
                         int max_conns = 1)
        : ssl_ctx_(boost::asio::ssl::context::tls_server),
          acceptor_(ioc_, boost::asio::ip::tcp::endpoint(
                              boost::asio::ip::make_address("127.0.0.1"), 0)),
          response_body_(std::move(response_body)),
          max_conns_(max_conns) {
        ssl_ctx_.use_certificate_chain_file(cert_path.string());
        ssl_ctx_.use_private_key_file(key_path.string(), boost::asio::ssl::context::pem);
        port_ = acceptor_.local_endpoint().port();
        worker_ = std::thread([this]() { serve(); });
    }

    ~OneShotTlsHttpServer() {
        boost::system::error_code ec;
        acceptor_.close(ec);
        if (worker_.joinable()) worker_.join();
    }

    //! Return the ephemeral loopback TCP port bound by this TLS test server.
    std::uint16_t port() const noexcept { return port_; }

private:
    //! Accept up to max_conns_ TLS connections and reply with HTTP 200 and response_body_.
    void serve() {
        namespace beast = boost::beast;
        namespace http = beast::http;
        namespace ssl = boost::asio::ssl;
        for (int i = 0; i < max_conns_; ++i) {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(ioc_);
            acceptor_.accept(sock, ec);
            if (ec) break;
            ssl::stream<boost::asio::ip::tcp::socket> tls_sock(std::move(sock), ssl_ctx_);
            tls_sock.handshake(ssl::stream_base::server, ec);
            if (ec) continue;
            beast::flat_buffer buf;
            http::request<http::vector_body<uint8_t>> req;
            http::read(tls_sock, buf, req, ec);
            if (ec) continue;
            http::response<http::string_body> res{http::status::ok, req.version()};
            res.set(http::field::content_type, "application/json");
            res.body() = response_body_;
            res.prepare_payload();
            http::write(tls_sock, res, ec);
            tls_sock.shutdown(ec);
        }
    }

    boost::asio::io_context ioc_;             //!< Boost.Asio I/O context for synchronous accepts.
    boost::asio::ssl::context ssl_ctx_;       //!< TLS server context loaded with the test cert and key.
    boost::asio::ip::tcp::acceptor acceptor_; //!< Loopback TCP acceptor bound to an ephemeral port.
    std::string response_body_;               //!< Static HTTP response body returned to each client.
    int max_conns_;                           //!< Maximum number of connections served before exiting.
    std::uint16_t port_ = 0;                  //!< Ephemeral loopback port assigned by the OS.
    std::thread worker_;                      //!< Background thread executing serve().
};

} // namespace

//
// TLS Hostname Verification & Audit Log Hardening
//

//! Verify that S3 TLS connections reject certificates with mismatched DNS SANs and accept matching IP SANs.
TEST(S3ShardBackend, TlsRejectsMismatchedServerHostnameAndAcceptsMatchingIp) {
    TempDir dir;

    // 1. CA-signed certificate issued for attacker.example must be REJECTED when connecting to 127.0.0.1
    {
        const auto pki = create_test_tls_pki(dir, "s3_bad", "attacker.example", "DNS:attacker.example");
        OneShotTlsHttpServer srv(pki.server_cert_path, pki.server_key_path, "");

        vault_gateway::S3BucketConfig cfg;
        cfg.use_tls = true;
        cfg.host = "127.0.0.1";
        cfg.port = std::to_string(srv.port());
        cfg.bucket = "shard-bucket";
        cfg.access_key = "testkey";
        cfg.secret_key = "testsecret";
        cfg.ca_file = pki.ca_cert_path.string();
        cfg.timeout_ms = 3000;

        vault_gateway::S3MultiBucketShardBackend backend({cfg, cfg, cfg});
        const std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};
        EXPECT_THROW(backend.write_shard("blob.enc", 0, payload), std::runtime_error);
    }

    // 2. CA-signed certificate with IP:127.0.0.1 SAN must SUCCEED
    {
        const auto pki = create_test_tls_pki(dir, "s3_ok", "127.0.0.1", "IP:127.0.0.1");
        OneShotTlsHttpServer srv(pki.server_cert_path, pki.server_key_path, "");

        vault_gateway::S3BucketConfig cfg;
        cfg.use_tls = true;
        cfg.host = "127.0.0.1";
        cfg.port = std::to_string(srv.port());
        cfg.bucket = "shard-bucket";
        cfg.access_key = "testkey";
        cfg.secret_key = "testsecret";
        cfg.ca_file = pki.ca_cert_path.string();
        cfg.timeout_ms = 3000;

        vault_gateway::S3MultiBucketShardBackend backend({cfg, cfg, cfg});
        const std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};
        EXPECT_NO_THROW(backend.write_shard("blob.enc", 0, payload));
    }
}

//! Verify that ControlClient rejects mismatched server certificates on both HTTPS info and WSS control channels.
TEST(ControlClient, TlsRejectsMismatchedServerHostname) {
    TempDir dir;
    const auto pki = create_test_tls_pki(dir, "ctrl_bad", "attacker.example", "DNS:attacker.example");
    const auto client_key_path = dir.file("client_ec.key");
    {
        auto client_key = generate_ec_p256_key();
        write_pem_key(client_key_path, client_key.get());
    }

    OneShotTlsHttpServer srv(
        pki.server_cert_path,
        pki.server_key_path,
        R"({"version":"1.0","udp_reflector_port":3478})",
        2);

    control_plane::ControlClient client(
        "wss://127.0.0.1:" + std::to_string(srv.port()),
        client_key_path.string(),
        "",
        pki.ca_cert_path.string());

    // Both HTTPS /api/v1/info and WSS /ws/control must reject the mismatched certificate
    EXPECT_THROW((void)client.fetch_server_info(), std::exception);
    EXPECT_THROW(client.connect_and_authenticate(), std::exception);
}

//! Verify that auditor_query rejects control characters in tokens/auditor IDs and MetadataIndex escapes audit log fields.
TEST(VaultHardening, RejectsControlCharactersInAuditorQueryAndEscapesAuditLog) {
    TempDir dir;
    const auto state_dir = dir.file("state");
    const auto cloud_dir = dir.file("cloud");
    std::filesystem::create_directories(state_dir);
    std::filesystem::create_directories(cloud_dir);
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(state_dir / "hsm_master.kek");

    vault_gateway::GatewayEngine engine(state_dir, 2, kms);
    ASSERT_TRUE(engine.metadata_index().verify_audit_chain());

    // 1. Crafted TOK_ identifier containing newline/tab must throw std::invalid_argument
    EXPECT_THROW(
        (void)engine.auditor_query("TOK_\nforged\t1", cloud_dir, {}, "deadbeef", "2099-01-01T00:00:00Z", "aud"),
        std::invalid_argument);

    // 2. Crafted auditor_id containing tab/CR/LF must throw std::invalid_argument
    EXPECT_THROW(
        (void)engine.auditor_query("Ahmed Hassan", cloud_dir, {}, "deadbeef", "2099-01-01T00:00:00Z", "aud\t\ninjected"),
        std::invalid_argument);

    EXPECT_TRUE(engine.metadata_index().verify_audit_chain());

    // 3. Defense-in-depth: direct MetadataIndex::log_security_event with tabs/newlines must escape safely
    const auto idx_file = state_dir / "vault_index.tsv";
    const auto audit_file = state_dir / "regtech_audit.log";
    {
        vault_index::MetadataIndex idx(idx_file, audit_file, kms);
        idx.log_security_event("TEST\tACTION", "line1\nline2\r\tcol");
        EXPECT_TRUE(idx.verify_audit_chain());
    }
    // Re-opening MetadataIndex and GatewayEngine on the same state_dir must verify cleanly without throwing
    EXPECT_NO_THROW({
        vault_index::MetadataIndex reloaded(idx_file, audit_file, kms);
        EXPECT_TRUE(reloaded.verify_audit_chain());
    });
    EXPECT_NO_THROW({
        vault_gateway::GatewayEngine reloaded_engine(state_dir, 2, kms);
        EXPECT_TRUE(reloaded_engine.metadata_index().verify_audit_chain());
    });
}




