/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/vault_gateway.hpp
    Purpose: Core orchestrator tying together KMS/HSM key management, streaming PII
             tokenization, BVL3 AEAD encryption, 2-of-3 erasure shards, and Ed25519 quorum auditing.
*/

#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
#include "at_rest_crypto.hpp"
#include "erasure_shard_backend.hpp"
#include "kms_provider.hpp"
#include "tokenizer.hpp"
#include "vault_index.hpp"

namespace vault_gateway {

// ----------------------------------------------------------------------------
// Gateway Operation Result & Challenge DTOs
// ----------------------------------------------------------------------------

//! Summary produced by `GatewayEngine::prepare_encrypted_offload()`
struct OffloadArtifact {
    std::filesystem::path encrypted_file_path; //!< Staged path to the encrypted BVL3 blob
    std::string blob_name;                     //!< Unique blob filename registered in `MetadataIndex`
    vault_token::SanitizeStats stats;          //!< Tokenization and IP-masking counters
    std::size_t padded_size_bytes = 0;         //!< Total 64 KiB-aligned ciphertext size in bytes
    std::size_t erasure_shard_bytes = 0;       //!< Size of each 2-of-3 XOR erasure shard in bytes
    double elapsed_ms = 0.0;                   //!< End-to-end offload wall time in milliseconds
    double records_per_sec = 0.0;              //!< Effective record processing throughput
};

//! Replay-proof quorum release challenge issued for offline Ed25519 officer signing
struct ReleaseChallenge {
    std::string target_token;                            //!< Resolved `TOK_*` token being queried
    std::vector<vault_index::BlobEntry> candidate_blobs; //!< Encrypted blobs containing `target_token`
    std::vector<std::string> registered_officers;        //!< IDs of officers with installed `.pub` keys
    std::size_t quorum_threshold = 2;                    //!< Minimum distinct officer approvals required
    std::string challenge_nonce_hex;                     //!< Single-use 32-char hex CSPRNG nonce
    std::string expires_utc;                             //!< Challenge expiry in UTC ISO-8601 format
};

//! Result of an auditor lookup and quorum-gated rehydration request
struct AuditorQueryResult {
    bool authorized = false;               //!< True if challenge + Ed25519 quorum verification succeeded
    bool found = false;                    //!< True if at least one matching transaction row was recovered
    std::string denial_reason;             //!< Human-readable reason when `authorized == false`
    std::string matched_token;             //!< Resolved `TOK_*` token queried
    std::vector<std::string> blob_names;   //!< Candidate blob names inspected during the query
    std::string restored_csv;              //!< Rehydrated matching CSV rows (header + matches)
    std::string raw_cloud_hex_preview;     //!< Hex preview of raw cloud ciphertext for zero-knowledge verification
    bool recovered_from_shards = false;    //!< True if any blob was reconstructed from 2-of-3 erasure shards
};

// ----------------------------------------------------------------------------
// Zero-Knowledge RegTech Gateway Engine
// ----------------------------------------------------------------------------

/*!
    @brief Hardened zero-knowledge RegTech gateway orchestrating egress offload and quorum audits.
    @note Enforces process memory hardening (`RLIMIT_CORE=0`), KMS/HSM DEK wrapping,
          O(1)-RAM streaming CSV tokenization into chunked BVL3 AEAD, HMAC-authenticated
          metadata/audit logging, Ed25519 M-of-N compliance quorum checks, automatic
          2-of-3 erasure shard recovery, and crash-safe Master KEK rotation.
*/
class GatewayEngine {
public:
    /*!
        @brief Constructs and initializes the gateway state under `state_dir`.
        @param state_dir        Root directory for gateway metadata, token vault, staging, and officer pubkeys.
        @param quorum_threshold Minimum distinct Ed25519 officer signatures required for release.
        @param kms              Optional KMS/HSM provider (defaults to `create_default_kms(state_dir)`).
        @param shard_backend    Optional erasure shard backend (defaults to env S3 backend or local filesystem).
        @note Automatically invokes `recover_incomplete_rotation_if_needed(state_dir)` before loading state.
    */
    explicit GatewayEngine(const std::filesystem::path& state_dir,
                           std::size_t quorum_threshold = 2,
                           std::shared_ptr<vault_kms::KeyManagementProvider> kms = nullptr,
                           std::shared_ptr<ErasureShardBackend> shard_backend = nullptr);

    //! Const access to the Ed25519 compliance quorum verifier
    const vault_index::QuorumGate& quorum_gate() const noexcept { return quorum_gate_; }
    //! Mutable access to the Ed25519 compliance quorum verifier (e.g., to reload public keys)
    vault_index::QuorumGate& quorum_gate() noexcept { return quorum_gate_; }
    //! Const access to the HMAC-authenticated metadata index and hash-chained audit log
    const vault_index::MetadataIndex& metadata_index() const noexcept { return metadata_index_; }
    //! Directory containing installed compliance officer Ed25519 public keys (`*.pub`)
    std::filesystem::path officer_pubkey_directory() const { return state_dir_ / "officers"; }
    //! Local staging directory where newly encrypted blobs are written prior to cloud upload
    std::filesystem::path staging_directory() const { return staging_dir_; }

    /*!
        @brief Generates and persists a fresh replay-proof quorum release challenge.
        @param raw_or_token_identifier Raw customer PII identifier or existing `TOK_*` token.
        @param ttl_seconds             Challenge lifetime in seconds before UTC expiry.
        @return `ReleaseChallenge` containing nonce, expiry, candidate blobs, and quorum metadata.
    */
    ReleaseChallenge prepare_release_challenge(
        const std::string& raw_or_token_identifier,
        std::int64_t ttl_seconds = vault_index::DEFAULT_CHALLENGE_TTL_SECONDS);

    //! Generates a synthetic CBE transaction CSV file with `row_count` rows in `staging_dir_`
    std::filesystem::path generate_synthetic_cbe_batch(std::size_t row_count = 10000) const;

    /*!
        @brief Runs the full O(1)-RAM egress pipeline on `raw_csv_path`.
        @param raw_csv_path Path to the raw 8-column CBE transaction CSV file.
        @return `OffloadArtifact` with staged blob path, metrics, and shard sizes.
        @note Streams CSV through `TokenVault` directly into `Bvl3StreamEncryptor`, wraps the
              fresh DEK via `kms_`, writes 2-of-3 erasure shards via `shard_backend_`, and
              registers the blob in `MetadataIndex`.
    */
    OffloadArtifact prepare_encrypted_offload(const std::filesystem::path& raw_csv_path);

    /*!
        @brief Executes a quorum-gated auditor query with automatic 2-of-3 shard recovery.
        @param raw_or_token_identifier Raw PII value or `TOK_*` token to search.
        @param cloud_storage_dir       Directory holding primary cloud-offloaded encrypted blobs.
        @param blob_quorum_approvals   Offline Ed25519 officer approvals bound to the challenge and blob.
        @param challenge_nonce_hex     Single-use challenge nonce issued by `prepare_release_challenge()`.
        @param expires_utc             Challenge expiry timestamp matching the issued challenge.
        @param auditor_id              Auditor identity recorded in the hash-chained audit log.
        @return `AuditorQueryResult` with authorization outcome, rehydrated CSV rows, and recovery flags.
    */
    AuditorQueryResult auditor_query(
        const std::string& raw_or_token_identifier,
        const std::filesystem::path& cloud_storage_dir,
        const std::vector<vault_index::OfficerApproval>& blob_quorum_approvals,
        const std::string& challenge_nonce_hex,
        const std::string& expires_utc,
        const std::string& auditor_id = "CBE-Auditor-01");

    /*!
        @brief Performs crash-safe rotation of the Master KEK, tokenizer pepper, index/audit MACs, and blobs.
        @param new_master_kek    New 256-bit Master KEK (only permitted when KMS allows in-app rotation).
        @param cloud_storage_dir Optional cloud directory whose blobs should also be re-tokenized/re-encrypted.
        @throws std::runtime_error If the active KMS prohibits in-app rotation or rotation fails.
    */
    void rotate_master_kek(
        const vault_crypto::SecretKey& new_master_kek,
        const std::filesystem::path& cloud_storage_dir = {});

    /*!
        @brief Recovers or rolls back any interrupted Master KEK rotation journal under `state_dir`.
        @param state_dir Gateway state directory to inspect for incomplete rotation markers.
        @note Exposed for crash-recovery testing; also called automatically during `GatewayEngine` construction.
    */
    static void recover_incomplete_rotation_if_needed(const std::filesystem::path& state_dir);

private:
    //! Resolves a raw PII identifier or `TOK_*` token into its canonical `TOK_*` form
    std::string resolve_to_token(const std::string& raw_or_token);
    //! Generates a unique timestamped encrypted blob filename
    static std::string make_blob_filename();
    //! Formats up to `max_bytes` of raw bytes into a printable hexadecimal preview string
    static std::string format_hex_dump(const std::uint8_t* bytes, std::size_t size, std::size_t max_bytes);
    //! Vector overload of `format_hex_dump()`
    static std::string format_hex_dump(const std::vector<uint8_t>& bytes, std::size_t max_bytes);

    //! Streams decryption of a blob, filtering rows containing `target_token` and rehydrating matches
    bool decrypt_and_filter_blob_stream(
        std::istream& in,
        std::size_t total_len,
        const vault_crypto::SecretKey& dek,
        const std::string& blob_name,
        const std::string& target_token,
        std::string& out_matched_rows,
        std::size_t& out_match_count) const;

    std::filesystem::path state_dir_;                         //!< Root gateway persistent state directory
    std::filesystem::path staging_dir_;                       //!< Local staging directory for encrypted blobs
    std::filesystem::path shards_dir_;                        //!< Default local directory for 2-of-3 erasure shards
    std::shared_ptr<vault_kms::KeyManagementProvider> kms_;   //!< Active KMS/HSM provider
    std::shared_ptr<ErasureShardBackend> shard_backend_;      //!< Active 2-of-3 erasure shard storage backend
    vault_token::TokenVault token_vault_;                     //!< Encrypted deterministic PII token vault
    vault_index::MetadataIndex metadata_index_;               //!< HMAC-authenticated blob index & audit chain
    vault_index::QuorumGate quorum_gate_;                     //!< Ed25519 M-of-N compliance quorum verifier
};

} // namespace vault_gateway
