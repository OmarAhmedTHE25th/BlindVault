/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/tokenizer.hpp
    Purpose: High-speed deterministic 128-bit PII tokenizer, IP masker, strict RFC 4180
             O(1)-RAM streaming CSV parser, and BVTK KMS-wrapped token vault.
*/

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iosfwd>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <openssl/evp.h>

#include "at_rest_crypto.hpp"
#include "kms_provider.hpp"

namespace vault_token {

// ----------------------------------------------------------------------------
// Token & BVTK Persistence Format Constants
// ----------------------------------------------------------------------------

inline constexpr std::array<uint8_t, 4> TOKEN_FILE_MAGIC = {'B', 'V', 'T', 'K'};         //!< Encrypted token vault file magic header
inline constexpr std::size_t WRAPPED_HEX_LEN = vault_crypto::WRAPPED_KEY_LEN * 2;        //!< Hex length of RFC 3394 wrapped DEK (80 chars)
inline constexpr std::size_t EXPECTED_CSV_COLUMNS = 8;                                   //!< Required column count for CBE transaction CSV rows

inline constexpr std::size_t TOKEN_DIGEST_BYTES = 16;                                    //!< 128-bit HMAC-SHA256 truncation length
inline constexpr std::size_t TOKEN_HEX_LEN = TOKEN_DIGEST_BYTES * 2;                     //!< 32 lowercase hexadecimal digest characters
inline constexpr std::size_t TOKEN_TOTAL_LEN = 4 + TOKEN_HEX_LEN;                        //!< Total token length (`"TOK_"` + 32 hex = 36 chars)

//! Validates exact BlindVault token syntax (`"TOK_"` followed by 32 lowercase hex digits)
[[nodiscard]] bool is_valid_token_format(std::string_view sv) noexcept;

// ----------------------------------------------------------------------------
// Transaction Record & Sanitization Metrics
// ----------------------------------------------------------------------------

//! Structured 8-column CBE financial transaction record
struct TransactionRecord {
    std::string tx_id;         //!< Transaction identifier (column 0)
    std::string timestamp;     //!< UTC timestamp string (column 1)
    std::string customer_name; //!< Customer full name or PII token (column 2)
    std::string national_id;   //!< National ID or PII token (column 3)
    std::string iban;          //!< IBAN account number or PII token (column 4)
    std::string source_ip;     //!< Client source IP or masked IP (column 5)
    std::string amount_egp;    //!< Transaction amount in EGP (column 6)
    std::string merchant;      //!< Merchant name/descriptor (column 7)
};

//! Counters accumulated during CSV or record sanitization
struct SanitizeStats {
    std::size_t records_processed = 0;    //!< Total data rows sanitized
    std::size_t pii_fields_tokenized = 0; //!< Total PII fields replaced with `TOK_*` tokens
    std::size_t ips_masked = 0;           //!< Total source IP addresses masked
};

// ----------------------------------------------------------------------------
// Heterogeneous Lookup Functors
// ----------------------------------------------------------------------------

//! Transparent `std::string_view` hash functor enabling zero-allocation `unordered_map` lookups
struct TransparentStringHash {
    using is_transparent = void;
    //! Hashes a `std::string_view`
    std::size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }
    //! Hashes a `std::string` via `std::string_view`
    std::size_t operator()(const std::string& s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
};

//! Transparent `std::string_view` equality functor enabling zero-allocation `unordered_map` lookups
struct TransparentStringEqual {
    using is_transparent = void;
    //! Compares two string views for exact byte equality
    bool operator()(std::string_view lhs, std::string_view rhs) const noexcept {
        return lhs == rhs;
    }
};

// ----------------------------------------------------------------------------
// Strict RFC 4180 Streaming CSV Parser
// ----------------------------------------------------------------------------

//! Error codes reported by `CsvParseException` during strict RFC 4180 CSV parsing
enum class ParseError {
    None,                            //!< No error
    FieldSizeLimitExceeded,          //!< Single field exceeded `CsvParserLimits::max_field_bytes`
    RecordSizeLimitExceeded,         //!< Cumulative record bytes exceeded `CsvParserLimits::max_record_bytes`
    ColumnCountLimitExceeded,        //!< Column count exceeded `CsvParserLimits::max_columns`
    ColumnCountMismatch,             //!< Record did not contain `EXPECTED_CSV_COLUMNS` fields
    UnclosedQuoteAtEof,              //!< Stream ended inside a quoted field
    UnexpectedQuoteInUnquotedField,  //!< Literal `"` appeared inside an unquoted field
    UnexpectedCharAfterClosingQuote, //!< Non-delimiter character followed a closing `"`
    StreamReadError,                 //!< Underlying `std::istream` encountered an I/O failure
    MultipleRecordsInSingleRow       //!< `parse_csv_row()` received more than one logical record
};

//! Exception carrying a machine-readable `ParseError` code and diagnostic message
class CsvParseException : public std::runtime_error {
public:
    //! Constructs a parse exception with error `code` and descriptive `message`
    CsvParseException(ParseError code, const std::string& message)
        : std::runtime_error(message), code_(code) {}

    //! Returns the structured `ParseError` code
    [[nodiscard]] ParseError code() const noexcept { return code_; }

private:
    ParseError code_; //!< Structured parse error classification
};

//! Hard memory and structural bounds enforced by `CsvStreamParser`
struct CsvParserLimits {
    std::size_t max_field_bytes = 64 * 1024;    //!< Maximum bytes per individual field (64 KiB)
    std::size_t max_record_bytes = 1024 * 1024; //!< Maximum total field bytes per record (1 MiB)
    std::size_t max_columns = 64;               //!< Maximum columns permitted in a single record
};

/*!
    @brief Strict RFC 4180 streaming CSV state machine with O(1) memory relative to file size.
    @note Memory usage is strictly bounded by `CsvParserLimits` (`max_record_bytes`,
          `max_field_bytes`, `max_columns`). Properly handles quoted fields spanning multiple
          physical lines (`\n` and `\r\n`), escaped double quotes (`""`), and arbitrary chunk
          boundaries while rejecting malformed quotes or oversized inputs with `CsvParseException`.
          Cleanses internal field/record buffers via `OPENSSL_cleanse()` on destruction.
*/
class CsvStreamParser {
public:
    //! Callback invoked for each parsed record with `(fields, record_index, start_line)`
    using RecordCallback = std::function<void(const std::vector<std::string>& fields,
                                              std::size_t record_index,
                                              std::size_t start_line)>;

    //! Constructs a parser enforcing `limits`
    explicit CsvStreamParser(CsvParserLimits limits = {});
    //! Cleanses buffered PII field data on destruction
    ~CsvStreamParser();

    CsvStreamParser(const CsvStreamParser&) = delete;
    CsvStreamParser& operator=(const CsvStreamParser&) = delete;

    //! Feeds an arbitrary byte chunk into the state machine, invoking `on_record` per complete row
    void feed(std::string_view chunk, const RecordCallback& on_record);
    //! Signals EOF, validates quote closure, and flushes any trailing record
    void finish(const RecordCallback& on_record);
    //! Reads `in` in `chunk_size` blocks through `feed()` and `finish()`
    void parse_stream(std::istream& in,
                      const RecordCallback& on_record,
                      std::size_t chunk_size = 16384);
    //! Resets parser state and cleanses in-flight buffers for reuse
    void reset() noexcept;

    //! Returns the active parser size and column limits
    [[nodiscard]] const CsvParserLimits& limits() const noexcept { return limits_; }

private:
    //! Internal RFC 4180 lexical state
    enum class State {
        FieldStart,         //!< Beginning of a new field
        UnquotedField,      //!< Inside an unquoted field
        QuotedField,        //!< Inside a `"..."` quoted field
        QuoteInQuotedField, //!< Saw `"` inside a quoted field (either `""` escape or closing quote)
        AfterCr             //!< Saw `\r` outside quotes; expecting optional `\n`
    };

    //! Appends a character to `current_field_`, enforcing field and record byte limits
    void append_field_char(char c);
    //! Moves `current_field_` into `current_record_`, enforcing `max_columns`
    void commit_current_field();
    //! Emits `current_record_` to `on_record` and resets per-record accumulators
    void emit_current_record(const RecordCallback& on_record);
    //! Securely zeroes `current_field_` and all entries of `current_record_`
    void cleanse_buffers() noexcept;

    CsvParserLimits limits_{};                //!< Configured field/record/column bounds
    State state_ = State::FieldStart;         //!< Current state-machine state
    bool in_record_ = false;                  //!< True once any character of the current row has been seen
    std::size_t line_number_ = 1;             //!< Current 1-based physical line number
    std::size_t record_index_ = 0;            //!< 0-based logical record counter
    std::size_t record_start_line_ = 1;       //!< Physical line number where the current record started
    std::size_t current_record_bytes_ = 0;    //!< Cumulative field bytes in `current_record_`
    std::string current_field_;               //!< Scratch buffer for the field currently being parsed
    std::vector<std::string> current_record_; //!< Accumulated fields for the in-progress record
};

// ----------------------------------------------------------------------------
// RFC 4180 CSV Formatting Helpers
// ----------------------------------------------------------------------------

//! Parses a single RFC 4180 CSV record; throws `CsvParseException` if malformed or multi-record
std::vector<std::string> parse_csv_row(std::string_view record_text);
//! Appends `field` to `out`, quoting and escaping `"` per RFC 4180 if required
void append_escaped_csv_field(std::string& out, std::string_view field);
//! Appends `field` to a `vault_crypto::SecureString`, quoting and escaping per RFC 4180 if required
void append_escaped_csv_field(vault_crypto::SecureString& out, std::string_view field);
//! Returns an RFC 4180-escaped copy of `field`
std::string escape_csv_field(std::string_view field);
//! Formats `cols` into a single RFC 4180 comma-separated row (without trailing newline)
std::string format_csv_row(const std::vector<std::string>& cols);

//! White-box test accessor friend declaration for `TokenVault` internals
struct TokenVaultTestAccessor;

// ----------------------------------------------------------------------------
// Deterministic KMS-Backed PII Token Vault
// ----------------------------------------------------------------------------

/*!
    @brief Thread-safe deterministic 128-bit PII tokenizer with KMS-wrapped BVTK persistence.
    @note Maps raw PII strings to collision-checked `TOK_<32-hex>` tokens using HMAC-SHA256
          keyed by a KMS-derived pepper. Persists bidirectional maps on disk inside a `BVTK`
          AES-256-GCM envelope whose DEK is wrapped by `KeyManagementProvider`.
*/
class TokenVault {
public:
    /*!
        @brief Opens or initializes a `TokenVault` backed by `storage_path` and `kms`.
        @param storage_path Path to the encrypted `BVTK` vault file on disk.
        @param kms          Active KMS/HSM provider used to wrap/unwrap the vault DEK and derive pepper.
        @param pepper       Optional explicit 32-byte pepper override (derived from `kms` if all-zero).
    */
    TokenVault(std::filesystem::path storage_path,
               std::shared_ptr<vault_kms::KeyManagementProvider> kms,
               const std::array<uint8_t, 32>& pepper = {});
    //! Frees OpenSSL EVP_MAC handles and cleanses sensitive pepper/mapping memory
    ~TokenVault();

    TokenVault(const TokenVault&) = delete;
    TokenVault& operator=(const TokenVault&) = delete;

    /*!
        @brief Re-derives the tokenizer pepper from `kms_` and re-tokenizes all stored entries.
        @return Map from previous `TOK_*` tokens to their newly generated `TOK_*` tokens
                so callers can remap `MetadataIndex` entries atomically.
    */
    std::unordered_map<std::string, std::string> rotate_kms_pepper();

    //! Deterministically tokenizes `raw_value` into a `TOK_<32-hex>` identifier (thread-safe)
    std::string tokenize(std::string_view raw_value);
    //! Resolves a `TOK_*` token back to its original raw PII value, or `std::nullopt` if unknown
    std::optional<std::string> detokenize(std::string_view token) const;

    //! Tokenizes PII columns and masks `source_ip` in a single `TransactionRecord`
    TransactionRecord sanitize_record(const TransactionRecord& raw, SanitizeStats* stats = nullptr);
    //! Restores tokenized PII fields in `clean` back to raw values for authorized auditors
    TransactionRecord rehydrate_record(const TransactionRecord& clean) const;

    //! In-memory RFC 4180 batch sanitization (requires exact 8 columns per row)
    std::string sanitize_csv_batch(std::string_view csv_text, SanitizeStats* out_stats = nullptr);
    //! In-memory RFC 4180 batch rehydration restoring `TOK_*` tokens to plaintext PII
    std::string rehydrate_csv_batch(std::string_view sanitized_csv) const;

    /*!
        @brief Streams RFC 4180 CSV sanitization in O(1) RAM relative to total file size.
        @param in         Input raw CSV stream (exact 8 columns per row).
        @param out        Output sanitized CSV stream.
        @param out_stats  Optional pointer receiving cumulative `SanitizeStats`.
        @param out_tokens Optional set collecting all distinct `TOK_*` tokens emitted.
    */
    void sanitize_csv_stream(std::istream& in,
                             std::ostream& out,
                             SanitizeStats* out_stats = nullptr,
                             std::unordered_set<std::string>* out_tokens = nullptr);

    //! Streams RFC 4180 CSV rehydration in O(1) RAM relative to total file size
    void rehydrate_csv_stream(std::istream& in, std::ostream& out) const;

    //! Encrypts the token mapping under a fresh DEK wrapped by the HSM/KMS and writes atomically (`0600`)
    void flush();

    //! Returns the number of unique PII values currently stored in the vault
    [[nodiscard]] std::size_t size() const;

private:
    friend struct TokenVaultTestAccessor;

    //! Initializes reusable OpenSSL `EVP_MAC` / `EVP_MAC_CTX` HMAC-SHA256 handles with `pepper_`
    void init_hmac_ctx();
    //! Internal unlocked tokenization returning a view into `forward_map_`
    std::string_view tokenize_view_unlocked(std::string_view raw_value);
    //! Computes candidate `TOK_<32-hex>` HMAC digest with optional domain-separated collision counter
    std::string compute_token_unlocked(std::string_view input, std::uint64_t collision_attempt = 0) const;
    //! Sanitizes a parsed 8-column record into `row_out` while holding `mutex_`
    template <typename RowBuffer>
    void sanitize_record_fields_unlocked(const std::vector<std::string>& cols,
                                         std::size_t record_index,
                                         std::size_t start_line,
                                         bool& first_record,
                                         RowBuffer& row_out,
                                         SanitizeStats* out_stats,
                                         std::unordered_set<std::string>* out_tokens);
    //! Rehydrates a parsed 8-column sanitized record into `row_out` while holding `mutex_`
    template <typename RowBuffer>
    void rehydrate_record_fields_unlocked(const std::vector<std::string>& cols,
                                          std::size_t record_index,
                                          std::size_t start_line,
                                          bool& first_record,
                                          RowBuffer& row_out) const;
    //! Loads and decrypts an existing `BVTK` file from `storage_path_` while holding `mutex_`
    void load_unlocked();

    std::filesystem::path storage_path_;                   //!< Path to the persisted `BVTK` encrypted vault file
    std::shared_ptr<vault_kms::KeyManagementProvider> kms_; //!< KMS/HSM provider for DEK wrapping and peppering
    std::array<uint8_t, 32> pepper_;                       //!< Active 256-bit HMAC-SHA256 tokenizer pepper
    EVP_MAC* hmac_alg_ = nullptr;                          //!< Cached OpenSSL `HMAC` algorithm handle
    mutable EVP_MAC_CTX* hmac_ctx_ = nullptr;              //!< Reusable OpenSSL HMAC-SHA256 context
    mutable std::mutex mutex_;                             //!< Guards maps, `hmac_ctx_`, and `dirty_`
    std::unordered_map<std::string, std::string, TransparentStringHash, TransparentStringEqual> forward_map_; //!< Raw PII -> `TOK_*` map
    std::unordered_map<std::string, std::string, TransparentStringHash, TransparentStringEqual> reverse_map_; //!< `TOK_*` -> Raw PII map
    bool dirty_ = false;                                   //!< True if in-memory maps have unflushed changes
};

} // namespace vault_token
