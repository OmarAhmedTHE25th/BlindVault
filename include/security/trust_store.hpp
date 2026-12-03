/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/security/trust_store.hpp
    Purpose: Persistent peer trust store mapping SHA-256 certificate fingerprints to human-readable peer names.
*/

#pragma once

#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace trust {

//! A single trusted peer record associating a certificate fingerprint with a display name.
struct Entry {
    std::string fingerprint; //!< Normalized 64-character lowercase hexadecimal SHA-256 digest.
    std::string name;        //!< Validated human-readable peer label (1-64 safe characters).
};

/*!
 * @brief Normalize a user-supplied SHA-256 fingerprint into canonical 64-char lowercase hex.
 * @param text Raw fingerprint text (e.g. `"AB:CD:..."` or `"abcd..."`; colons and spaces are stripped).
 * @return 64 lowercase hex characters, or `std::nullopt` if invalid or wrong length.
 */
std::optional<std::string> normalize_fingerprint(std::string_view text);

//! Format a normalized lowercase hex fingerprint as colon-separated uppercase byte pairs (`"3A:7B:..."`).
std::string display_fingerprint(const std::string& normalized);

//! Return `true` if `name` is 1-64 characters containing only alphanumerics, `.`, `_`, or `-`.
bool valid_name(std::string_view name);

namespace detail {
//! Strip leading and trailing ASCII whitespace from `s`.
std::string trim(std::string_view s);
} // namespace detail

/*!
 * @brief Parse plain-text trust list contents (`<fingerprint> <name>` per line, `#` comments ignored).
 * @param text Raw file contents to parse.
 * @param warnings Optional output vector populated with human-readable diagnostics for malformed or duplicate lines.
 * @return Validated list of unique trust entries.
 * @note Malformed lines never grant trust; they are skipped and reported via `warnings`.
 */
std::vector<Entry> parse(std::string_view text, std::vector<std::string>* warnings = nullptr);

//! Serialize a list of trust entries into canonical plain-text format with a header comment.
std::string serialize(const std::vector<Entry>& entries);

/*!
 * @brief Thread-safe, file-backed peer trust list (analogous to SSH `known_hosts`).
 *
 * Every query re-reads the backing file under a mutex so peer additions or revocations
 * take effect immediately in a running receiver without requiring a restart.
 */
class TrustStore {
public:
    //! Construct a `TrustStore` backed by `file` (the file need not exist yet).
    explicit TrustStore(std::filesystem::path file);

    //! Return the filesystem path of the backing trust list file.
    [[nodiscard]] const std::filesystem::path& path() const { return file_; }

    //! Return all valid entries currently stored in the trust file, optionally collecting parse warnings.
    std::vector<Entry> list(std::vector<std::string>* warnings = nullptr) const;

    //! Look up the peer name associated with `normalized_fingerprint`, or `std::nullopt` if untrusted.
    std::optional<std::string> find_name(const std::string& normalized_fingerprint) const;

    //! Return `true` if `normalized_fingerprint` is present in the trust store.
    bool is_trusted(const std::string& normalized_fingerprint) const;

    /*!
     * @brief Validate and add a new trusted peer to the backing file atomically.
     * @param fingerprint_text Raw SHA-256 fingerprint (normalized before storage).
     * @param name Human-readable peer name (must be unique and pass `valid_name`).
     * @return Empty string on success, or a human-readable error message on validation/I/O failure.
     */
    std::string add(std::string_view fingerprint_text, std::string_view name) const;

    /*!
     * @brief Remove a trusted peer matched by either exact name or normalized fingerprint.
     * @param who Peer name or SHA-256 fingerprint to revoke.
     * @return Empty string on success, or an error message if no matching entry exists or write fails.
     */
    std::string remove(std::string_view who) const;

private:
    //! Read and parse `file_` while `mutex_` is already held; returns an empty vector if the file does not exist.
    std::vector<Entry> read_unlocked(std::vector<std::string>* warnings) const;

    //! Atomically persist `entries` via a `.tmp` sibling file and rename while `mutex_` is held.
    std::string write_unlocked(const std::vector<Entry>& entries) const;

    std::filesystem::path file_; //!< Path to the plain-text trust list file.
    mutable std::mutex mutex_;   //!< Serializes reads and atomic read-modify-write updates.
};

} // namespace trust
