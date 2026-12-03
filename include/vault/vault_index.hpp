/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/vault_index.hpp
    Purpose: HMAC-authenticated metadata index, asymmetric Ed25519 M-of-N compliance
             quorum gate, offline officer signing helpers, and hash-chained audit log.
*/

#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <openssl/evp.h>
#include "at_rest_crypto.hpp"
#include "kms_provider.hpp"

namespace vault_index {

// ----------------------------------------------------------------------------
// Quorum Challenge & Metadata Index Data Types
// ----------------------------------------------------------------------------

inline constexpr std::int64_t DEFAULT_CHALLENGE_TTL_SECONDS = 300; //!< Default release challenge validity window (5 minutes)

//! Metadata record describing a single encrypted cloud blob in `MetadataIndex`
struct BlobEntry {
    std::string blob_name;        //!< Encrypted blob filename (e.g., `"vault_batch_1731870000.enc"`)
    std::string wrapped_dek_hex;  //!< 80-char hex encoding the 40-byte RFC 3394 wrapped DEK
    std::size_t record_count = 0; //!< Number of transaction records stored in the blob
    std::size_t padded_bytes = 0; //!< Total 64 KiB-aligned ciphertext size in bytes
    std::string created_utc;      //!< Creation timestamp in UTC ISO-8601 format
};

//! Single compliance officer's offline Ed25519 release approval
struct OfficerApproval {
    std::string officer_id;    //!< Officer identifier matching `<officer_id>.pub` on the gateway
    std::string signature_hex; //!< 128-char hex encoding the 64-byte Ed25519 signature
};

//! Persisted single-use quorum challenge state tracked by `MetadataIndex`
struct ChallengeRecord {
    std::string nonce_hex;    //!< 32-char hex encoding 16 CSPRNG bytes
    std::string target_token; //!< Bound `TOK_*` token authorized by this challenge
    std::string expires_utc;  //!< UTC ISO-8601 expiry timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
    bool consumed = false;    //!< True once consumed to prevent signature replay
};

// ----------------------------------------------------------------------------
// Challenge Nonce, UTC Timestamp & Offline Ed25519 Officer Signing Helpers
// ----------------------------------------------------------------------------

//! Generates a cryptographically random 16-byte challenge nonce encoded as 32 lowercase hex chars
std::string generate_challenge_nonce_hex();

//! Formats a UTC ISO-8601 timestamp (`"YYYY-MM-DDTHH:MM:SSZ"`) at `now + offset_seconds`
std::string utc_iso_offset_seconds(std::int64_t offset_seconds = 0);

//! Returns true if `expires_utc` is malformed or at/past the current UTC time
bool is_utc_iso_expired(const std::string& expires_utc);

/*!
    @brief Builds the canonical release payload signed offline by each Compliance Officer.
    @param officer_id          Signing officer's identifier.
    @param target_token        Target `TOK_*` token being released.
    @param blob_name           Encrypted blob filename.
    @param wrapped_dek_hex     RFC 3394 wrapped DEK hex bound to the blob.
    @param challenge_nonce_hex Single-use challenge nonce hex.
    @param expires_utc         Challenge UTC ISO-8601 expiration timestamp.
    @return Canonical byte string authenticated under Ed25519.
*/
std::string build_release_payload(const std::string& officer_id,
                                  const std::string& target_token,
                                  const std::string& blob_name,
                                  const std::string& wrapped_dek_hex,
                                  const std::string& challenge_nonce_hex,
                                  const std::string& expires_utc);

/*!
    @brief Generates an offline Ed25519 compliance officer keypair.
    @param priv_pem_path Output path for the officer's private key PEM (`0600`, kept offline).
    @param pub_pem_path  Output path for the officer's public key PEM (installed on the Gateway).
    @note Separation of duties: run strictly on each officer's workstation/HSM; only `.pub` files
          are deployed to the Gateway host.
*/
void generate_officer_ed25519_keypair(const std::filesystem::path& priv_pem_path,
                                      const std::filesystem::path& pub_pem_path);

/*!
    @brief Signs a canonical blob release payload offline using an officer's Ed25519 private key.
    @param priv_pem_path       Path to the officer's Ed25519 private key PEM.
    @param officer_id          Officer identifier.
    @param target_token        Target `TOK_*` token.
    @param blob_name           Encrypted blob filename.
    @param wrapped_dek_hex     Wrapped DEK hex string.
    @param challenge_nonce_hex Single-use challenge nonce hex.
    @param expires_utc         Challenge UTC ISO-8601 expiration timestamp.
    @return 128-character lowercase hex Ed25519 signature.
    @note Run exclusively on each officer's offline device; never invoked by `GatewayEngine`.
*/
std::string sign_blob_release_offline(const std::filesystem::path& priv_pem_path,
                                      const std::string& officer_id,
                                      const std::string& target_token,
                                      const std::string& blob_name,
                                      const std::string& wrapped_dek_hex,
                                      const std::string& challenge_nonce_hex,
                                      const std::string& expires_utc);

// ----------------------------------------------------------------------------
// Gateway-Side Ed25519 M-of-N Compliance Quorum Verifier
// ----------------------------------------------------------------------------

/*!
    @brief Gateway-side asymmetric Ed25519 M-of-N compliance quorum verifier.
    @note Holds ONLY officer Ed25519 public keys (`*.pub`) on disk and has zero in-process
          signing capability. Binds approvals to `(officer_id, target_token, blob_name,
          wrapped_dek_hex, challenge_nonce_hex, expires_utc)` so forged index entries or
          replayed signatures cannot bypass quorum.
*/
class QuorumGate {
public:
    //! Shared ownership alias for OpenSSL `EVP_PKEY` public keys
    using PkeyPtr = std::shared_ptr<EVP_PKEY>;

    //! Loads officer `*.pub` keys from `officer_pubkey_dir` and sets the required quorum `threshold`
    explicit QuorumGate(std::filesystem::path officer_pubkey_dir, std::size_t threshold = 2);

    //! Rescans `officer_pubkey_dir_` and reloads all valid Ed25519 `*.pub` keys
    void reload_public_keys();

    //! Returns the minimum number of distinct valid officer approvals required
    std::size_t threshold() const noexcept { return threshold_; }
    //! Returns the count of currently loaded officer public keys
    std::size_t registered_officer_count() const noexcept { return officer_pubkeys_.size(); }

    //! Returns sorted identifiers of all registered officers
    std::vector<std::string> registered_officers() const;

    /*!
        @brief Verifies challenge non-expiry and that `>= threshold_` distinct officers signed this release.
        @param target_token        Target `TOK_*` token.
        @param blob                Metadata entry for the blob being released.
        @param challenge_nonce_hex Single-use challenge nonce hex.
        @param expires_utc         Challenge UTC ISO-8601 expiry timestamp.
        @param approvals           Submitted offline officer Ed25519 approvals.
        @return True if unexpired and quorum threshold is satisfied by distinct registered officers.
    */
    bool verify_blob_release(const std::string& target_token,
                             const BlobEntry& blob,
                             const std::string& challenge_nonce_hex,
                             const std::string& expires_utc,
                             const std::vector<OfficerApproval>& approvals) const;

private:
    //! Loads and validates a single Ed25519 public key PEM file from disk
    static PkeyPtr load_public_key(const std::filesystem::path& pub_path);

    std::filesystem::path officer_pubkey_dir_;               //!< Directory storing officer `*.pub` PEM files
    std::size_t threshold_;                                  //!< Required M-of-N quorum approval count
    std::unordered_map<std::string, PkeyPtr> officer_pubkeys_; //!< Map from `officer_id` to verified Ed25519 `EVP_PKEY`
};

// ----------------------------------------------------------------------------
// HMAC-Authenticated Metadata Index & Hash-Chained Audit Log
// ----------------------------------------------------------------------------

/*!
    @brief Thread-safe HMAC-authenticated blob index and cryptographic hash-chained audit log.
    @note Authenticates the entire index file with `kms_->hmac_index_hex()` and links every
          audit log entry sequentially via `kms_->hmac_audit_hex()`, detecting any offline
          tampering, truncation, or reordering on startup and on demand.
*/
class MetadataIndex {
public:
    /*!
        @brief Loads and verifies `index_file` and `audit_log_file` using `kms`.
        @param index_file     Path to the HMAC-authenticated metadata index file.
        @param audit_log_file Path to the append-only HMAC hash-chained audit log.
        @param kms            Active KMS/HSM provider performing index and audit HMAC operations.
        @throws std::runtime_error If index MAC or audit hash-chain verification fails.
    */
    MetadataIndex(std::filesystem::path index_file,
                  std::filesystem::path audit_log_file,
                  std::shared_ptr<vault_kms::KeyManagementProvider> kms);

    //! Registers a newly offloaded blob and associates all `tokens_in_blob` with it
    void register_blob(const BlobEntry& entry, const std::vector<std::string>& tokens_in_blob);

    //! Returns all `BlobEntry` records known to contain `token`
    std::vector<BlobEntry> find_candidate_blobs(const std::string& token) const;
    //! Returns a snapshot of all registered `BlobEntry` records
    std::vector<BlobEntry> blob_entries() const;

    //! Updates the RFC 3394 `wrapped_dek_hex` for `blob_name` and persists the authenticated index
    void update_wrapped_dek(const std::string& blob_name, const std::string& wrapped_dek_hex);
    //! Updates both `wrapped_dek_hex` and `padded_bytes` for `blob_name` and persists the index
    void update_blob_metadata(const std::string& blob_name,
                              const std::string& wrapped_dek_hex,
                              std::size_t padded_bytes);
    //! Re-keys `token_to_blobs_` after a tokenizer pepper rotation using `old_to_new`
    void remap_tokens(const std::unordered_map<std::string, std::string>& old_to_new);

    //! Persists a newly issued single-use release challenge
    void issue_challenge(const std::string& nonce_hex,
                         const std::string& target_token,
                         const std::string& expires_utc);

    //! Checks that `nonce_hex` exists, is unconsumed, matches `(target_token, expires_utc)`, and is unexpired
    bool validate_challenge_active(const std::string& nonce_hex,
                                   const std::string& target_token,
                                   const std::string& expires_utc) const;

    //! Permanently marks `nonce_hex` as consumed and persists the authenticated index
    void consume_challenge(const std::string& nonce_hex);

    //! Looks up a persisted `ChallengeRecord` by `nonce_hex`
    std::optional<ChallengeRecord> find_challenge(const std::string& nonce_hex) const;

    //! Re-computes index HMAC and re-chains the audit log under rotated KMS keys
    void reauthenticate_after_kms_rotation();

    //! Appends a tamper-evident hash-chained security event entry to the audit log
    void log_security_event(const std::string& action, const std::string& detail);

    //! Re-verifies every HMAC link in `regtech_audit.log` from genesis to latest entry
    bool verify_audit_chain() const;

private:
    //! Returns the current UTC timestamp formatted as ISO-8601
    static std::string current_utc_iso();

    //! Appends a hash-chained audit entry while holding `mutex_`
    void append_chained_audit_unlocked(const std::string& action, const std::string& detail);

    //! Verifies every sequential HMAC link in `path`, returning next sequence number and tip MAC
    static bool verify_audit_file_internal(const std::filesystem::path& path,
                                           const std::shared_ptr<vault_kms::KeyManagementProvider>& kms,
                                           uint64_t& out_next_seq,
                                           std::string& out_last_mac);

    //! Loads and verifies the existing audit chain during startup while holding `mutex_`
    void load_and_verify_audit_chain_unlocked();

    //! Serializes blobs, token mappings, and challenges into a canonical deterministic body
    std::string serialize_canonical_body_unlocked() const;
    //! Computes index HMAC via `kms_` and atomically persists `index_file_` (`0600`)
    void save_authenticated_index_unlocked() const;
    //! Loads `index_file_`, verifies its HMAC via `kms_`, and populates in-memory maps
    void load_and_verify_index_unlocked();

    std::filesystem::path index_file_;                                           //!< Path to the HMAC-authenticated metadata index
    std::filesystem::path audit_log_file_;                                       //!< Path to the hash-chained audit log
    mutable std::mutex mutex_;                                                   //!< Serializes index, challenge, and audit mutations
    std::unordered_map<std::string, BlobEntry> blobs_;                           //!< `blob_name` -> `BlobEntry` registry
    std::unordered_map<std::string, std::unordered_set<std::string>> token_to_blobs_; //!< Inverted index: `TOK_*` -> set of `blob_name`s
    std::unordered_map<std::string, ChallengeRecord> challenges_;                //!< `nonce_hex` -> `ChallengeRecord` table
    uint64_t audit_seq_ = 1;                                                     //!< Next monotonic audit log sequence number
    std::string last_audit_mac_ = std::string(64, '0');                          //!< Previous entry HMAC hex (64 zeros for genesis)
    std::shared_ptr<vault_kms::KeyManagementProvider> kms_;                      //!< KMS/HSM provider for index and audit HMACs
};

} // namespace vault_index
