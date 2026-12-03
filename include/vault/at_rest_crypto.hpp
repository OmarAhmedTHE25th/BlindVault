/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/at_rest_crypto.hpp
    Purpose: Hardened at-rest cryptography, move-only RAII secret containers,
             BVL2/BVL3 AES-256-GCM AEAD, RFC 3394 key wrapping, and 2-of-3 XOR erasure coding.
*/

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iosfwd>
#include <streambuf>
#include <string>
#include <string_view>
#include <vector>
#include <openssl/crypto.h>

#ifndef _WIN32
#include <sys/types.h>
#endif

namespace vault_crypto {

// ----------------------------------------------------------------------------
// Cryptographic Format Constants
// ----------------------------------------------------------------------------

inline constexpr std::array<uint8_t, 4> MAGIC      = {'B', 'V', 'L', '2'};          //!< Legacy single-shot BVL2 envelope magic header
inline constexpr std::array<uint8_t, 4> MAGIC_BVL3 = {'B', 'V', 'L', '3'};          //!< Streaming chunked BVL3 AEAD magic header
inline constexpr std::size_t KEY_LEN               = 32;                            //!< 256-bit AES key length in bytes
inline constexpr std::size_t WRAPPED_KEY_LEN       = 40;                            //!< RFC 3394 wrapped key length (32-byte DEK -> 40 bytes)
inline constexpr std::size_t IV_LEN                = 12;                            //!< 96-bit AES-GCM nonce length in bytes
inline constexpr std::size_t TAG_LEN               = 16;                            //!< 128-bit AES-GCM authentication tag length in bytes
inline constexpr std::size_t HEADER_LEN            = MAGIC.size() + IV_LEN + TAG_LEN; //!< BVL2 envelope header length (32 bytes)
inline constexpr std::size_t BUCKET_ALIGN          = 65536;                         //!< 64 KiB fixed-bucket alignment for traffic-analysis padding

// ----------------------------------------------------------------------------
// BVL3 Streaming Chunked AEAD Layout Constants
// ----------------------------------------------------------------------------

inline constexpr std::size_t BVL3_HEADER_LEN       = 32;                            //!< BVL3 file header (4B magic + 12B base_iv + 4B chunk_size + 12B reserved)
inline constexpr std::size_t BVL3_FRAME_BYTES      = 65536;                         //!< Exact 64 KiB frame size on disk/wire
inline constexpr std::size_t BVL3_FRAME_CT_BYTES   = BVL3_FRAME_BYTES - TAG_LEN;    //!< Per-frame ciphertext capacity (65520 bytes)
inline constexpr std::size_t BVL3_MAX_CHUNK_PLAIN  = BVL3_FRAME_CT_BYTES - 4;       //!< Maximum plaintext payload per frame (65516 bytes + 4B length prefix)

/*!
    @brief Hardens process memory against secret leakage.
    @note Disables core dumps (`RLIMIT_CORE = 0`) and applies platform-specific dumpability restrictions.
*/
void harden_process_memory();

// ----------------------------------------------------------------------------
// Move-Only RAII Secret Containers
// ----------------------------------------------------------------------------

/*!
    @brief Move-only RAII container for a 256-bit cryptographic key.
    @note Prevents accidental key copies in RAM and unconditionally wipes key bytes
          via `OPENSSL_cleanse()` on move and destruction.
*/
struct SecretKey {
    std::array<uint8_t, KEY_LEN> bytes{}; //!< Raw 256-bit key material

    SecretKey() = default;
    //! Wipes key material on destruction
    ~SecretKey() { cleanse(); }

    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;

    //! Move constructor; cleanses the source key buffer
    SecretKey(SecretKey&& other) noexcept : bytes(other.bytes) {
        other.cleanse();
    }
    //! Move assignment; cleanses both prior destination and source buffers
    SecretKey& operator=(SecretKey&& other) noexcept {
        if (this != &other) {
            cleanse();
            bytes = other.bytes;
            other.cleanse();
        }
        return *this;
    }

    //! Securely zeroes the key buffer using `OPENSSL_cleanse()`
    void cleanse() noexcept {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }

    //! Mutable pointer to raw key bytes
    uint8_t* data() noexcept { return bytes.data(); }
    //! Const pointer to raw key bytes
    [[nodiscard]] const uint8_t* data() const noexcept { return bytes.data(); }
    //! Fixed key size in bytes (`KEY_LEN`)
    static constexpr std::size_t size() noexcept { return KEY_LEN; }

    //! Constant-time key comparison via `CRYPTO_memcmp()`
    bool operator==(const SecretKey& o) const noexcept {
        return CRYPTO_memcmp(bytes.data(), o.bytes.data(), KEY_LEN) == 0;
    }
};

/*!
    @brief Move-only RAII byte buffer that wipes plaintext from RAM on destruction.
    @note Cleanses existing contents via `OPENSSL_cleanse()` on destruction and move assignment.
*/
class SecretBuffer {
public:
    SecretBuffer() = default;
    //! Allocates a zero-initialized buffer of `n` bytes
    explicit SecretBuffer(std::size_t n) : data_(n) {}
    //! Wipes buffer contents on destruction
    ~SecretBuffer() { cleanse(); }

    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;

    //! Move constructor transferring buffer ownership
    SecretBuffer(SecretBuffer&& other) noexcept : data_(std::move(other.data_)) {}
    //! Move assignment; cleanses prior contents before transferring ownership
    SecretBuffer& operator=(SecretBuffer&& other) noexcept {
        if (this != &other) {
            cleanse();
            data_ = std::move(other.data_);
        }
        return *this;
    }

    //! Securely zeroes all bytes currently held in the buffer
    void cleanse() noexcept {
        if (!data_.empty()) {
            OPENSSL_cleanse(data_.data(), data_.size());
        }
    }

    //! Mutable reference to the underlying byte vector
    std::vector<uint8_t>& vec() noexcept { return data_; }
    //! Const reference to the underlying byte vector
    [[nodiscard]] const std::vector<uint8_t>& vec() const noexcept { return data_; }
    //! Copies buffer bytes into a `std::string`
    [[nodiscard]] std::string as_string() const {
        return std::string(reinterpret_cast<const char*>(data_.data()), data_.size());
    }

private:
    std::vector<uint8_t> data_; //!< Underlying sensitive byte storage
};

/*!
    @brief Move-only RAII character buffer with explicit heap ownership (no SSO).
    @note Unconditionally wipes the entire allocated capacity via `OPENSSL_cleanse()`
          on reallocation, `clear()`, and destruction.
*/
class SecureString {
public:
    SecureString() = default;
    //! Allocates a heap buffer with at least `initial_cap` bytes of capacity
    explicit SecureString(std::size_t initial_cap);
    //! Wipes and releases the heap buffer
    ~SecureString();

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    //! Move constructor transferring heap ownership
    SecureString(SecureString&& other) noexcept;
    //! Move assignment; wipes existing buffer before taking ownership
    SecureString& operator=(SecureString&& other) noexcept;

    //! Ensures capacity of at least `new_cap`, wiping any replaced allocation
    void reserve(std::size_t new_cap);
    //! Appends a string view to the buffer
    void append(std::string_view sv);
    //! Appends `len` bytes from `data` to the buffer
    void append(const char* data, std::size_t len);
    //! Appends a single character to the buffer
    void push_back(char c);
    //! Wipes contents and resets logical size to zero while retaining capacity
    void clear() noexcept;
    //! Securely zeroes the entire allocated capacity via `OPENSSL_cleanse()`
    void cleanse() noexcept;

    //! Mutable pointer to the underlying character buffer
    [[nodiscard]] char* data() noexcept { return buf_; }
    //! Const pointer to the underlying character buffer
    [[nodiscard]] const char* data() const noexcept { return buf_; }
    //! Current logical length in bytes
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    //! Current allocated heap capacity in bytes
    [[nodiscard]] std::size_t capacity() const noexcept { return cap_; }
    //! Returns true if the buffer has zero logical length
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    //! Non-owning view over the active characters
    [[nodiscard]] std::string_view view() const noexcept {
        return buf_ ? std::string_view(buf_, size_) : std::string_view{};
    }

private:
    //! Cleanses and frees `buf_`, resetting pointers and counters
    void wipe_and_release() noexcept;

    char* buf_ = nullptr; //!< Heap-allocated character buffer (no SSO)
    std::size_t size_ = 0; //!< Active byte count
    std::size_t cap_ = 0;  //!< Allocated capacity in bytes
};

// ----------------------------------------------------------------------------
// Key Generation, Encoding & Secret File Persistence
// ----------------------------------------------------------------------------

//! Generates a cryptographically random 256-bit `SecretKey` via OpenSSL CSPRNG
SecretKey generate_key();
//! Encodes `len` raw bytes into lowercase hexadecimal
std::string bytes_to_hex(const uint8_t* data, std::size_t len);
//! Decodes a hexadecimal string into raw bytes; throws on invalid length or characters
std::vector<uint8_t> hex_to_bytes(const std::string& hex_str);

/*!
    @brief Atomically writes sensitive data to `path` with owner-only (`0600`) permissions.
    @param path    Destination file path.
    @param content Sensitive payload to persist.
    @throws std::runtime_error On I/O, permission, or atomic rename failure.
*/
void write_secret_file_0600(const std::filesystem::path& path, std::string_view content);

// ----------------------------------------------------------------------------
// Internal Test & Fault-Injection Hooks
// ----------------------------------------------------------------------------

namespace detail {

//! Callback invoked in tests whenever `SecureString` wipes memory
using SecureStringWipeObserver = void(*)(const char* data, std::size_t len);
//! Installs or clears a test observer for `SecureString` wipe operations
void set_secure_string_wipe_observer_for_test(SecureStringWipeObserver obs) noexcept;

#ifndef _WIN32
//! Injectable POSIX syscall table for testing atomic file persistence and failure paths
struct PosixFileOps {
    int (*open_fn)(const char* path, int flags, unsigned int mode) = nullptr;           //!< `open(2)` hook
    ssize_t (*write_fn)(int fd, const void* buf, std::size_t count) = nullptr;          //!< `write(2)` hook
    int (*fsync_fn)(int fd) = nullptr;                                                  //!< `fsync(2)` hook
    int (*close_fn)(int fd) = nullptr;                                                  //!< `close(2)` hook
    int (*rename_fn)(const char* oldpath, const char* newpath) = nullptr;               //!< `rename(2)` hook
    int (*unlink_fn)(const char* path) = nullptr;                                       //!< `unlink(2)` hook
};

//! Returns the default `PosixFileOps` table bound to libc syscalls
PosixFileOps default_posix_file_ops() noexcept;
//! POSIX implementation of `write_secret_file_0600()` parameterized by `PosixFileOps`
void write_secret_file_0600_posix(const std::filesystem::path& path,
                                  std::string_view content,
                                  const PosixFileOps& ops);
//! POSIX implementation of `decrypt_stream_to_file_atomic()` parameterized by `PosixFileOps`
void decrypt_stream_to_file_atomic_posix(std::istream& in, std::size_t total_len,
                                         const SecretKey& dek, std::string_view blob_name,
                                         const std::filesystem::path& output_path,
                                         const PosixFileOps& ops);
#endif

} // namespace detail

// ----------------------------------------------------------------------------
// HMAC, Subkey Derivation & RFC 3394 Key Wrapping
// ----------------------------------------------------------------------------

//! Computes HMAC-SHA256 over `message` and returns a 64-character lowercase hex digest
std::string hmac_sha256_hex(const uint8_t* key, std::size_t key_len, std::string_view message);
//! Derives a domain-separated 256-bit subkey from `master_key` and `context_label`
SecretKey derive_subkey(const SecretKey& master_key, std::string_view context_label);
//! Constant-time comparison of two hexadecimal strings
bool constant_time_hex_equal(const std::string& hex_a, const std::string& hex_b);

/*!
    @brief Wraps a 32-byte DEK under `master_kek` using RFC 3394 AES-256 Key Wrap.
    @param dek        Data Encryption Key to wrap.
    @param master_kek Master Key Encryption Key.
    @return 80-character lowercase hex string encoding the 40-byte wrapped key.
*/
std::string wrap_dek_hex(const SecretKey& dek, const SecretKey& master_kek);

/*!
    @brief Unwraps an 80-character RFC 3394 hex key under `master_kek`.
    @param wrapped_hex 80-character hex-encoded wrapped DEK.
    @param master_kek  Master Key Encryption Key.
    @return Unwrapped transient `SecretKey`.
    @throws std::runtime_error If integrity check fails or input length is invalid.
*/
SecretKey unwrap_dek_hex(const std::string& wrapped_hex, const SecretKey& master_kek);

// ----------------------------------------------------------------------------
// Traffic-Analysis Bucket Padding & Legacy BVL2 AEAD Envelopes
// ----------------------------------------------------------------------------

//! Pads `plaintext` with a length prefix and CSPRNG filler up to a multiple of `align` bytes
SecretBuffer pad_to_bucket(const uint8_t* plaintext, std::size_t len, std::size_t align = BUCKET_ALIGN);
//! Strips length-prefixed bucket padding and returns the original plaintext
SecretBuffer unpad_from_bucket(const SecretBuffer& padded);

/*!
    @brief Encrypts a byte buffer into a legacy single-shot BVL2 AES-256-GCM envelope.
    @param plaintext     Pointer to plaintext bytes.
    @param plaintext_len Length of plaintext in bytes.
    @param dek           256-bit Data Encryption Key.
    @param pad_traffic   If true, applies 64 KiB traffic-analysis bucket padding before encryption.
    @param aad           Optional Additional Authenticated Data bound to the GCM tag.
    @return Serialized BVL2 envelope (`MAGIC || IV || TAG || CIPHERTEXT`).
*/
std::vector<uint8_t> encrypt_envelope(const uint8_t* plaintext, std::size_t plaintext_len,
                                      const SecretKey& dek, bool pad_traffic = true,
                                      std::string_view aad = {});
//! String overload of `encrypt_envelope()` for legacy BVL2 single-shot encryption
std::vector<uint8_t> encrypt_envelope(const std::string& plaintext, const SecretKey& dek,
                                      bool pad_traffic = true, std::string_view aad = {});

/*!
    @brief Authenticates and decrypts a legacy single-shot BVL2 AES-256-GCM envelope.
    @param envelope      Pointer to BVL2 envelope bytes.
    @param envelope_len  Length of envelope in bytes.
    @param dek           256-bit Data Encryption Key.
    @param unpad_traffic If true, removes 64 KiB bucket padding after decryption.
    @param aad           Optional Additional Authenticated Data expected by the GCM tag.
    @return Decrypted plaintext in a move-only `SecretBuffer`.
    @throws std::runtime_error On magic mismatch, truncation, or GCM tag verification failure.
*/
SecretBuffer decrypt_envelope(const uint8_t* envelope, std::size_t envelope_len,
                              const SecretKey& dek, bool unpad_traffic = true,
                              std::string_view aad = {});

// ----------------------------------------------------------------------------
// Streaming O(1)-RAM BVL3 Chunked AEAD
// ----------------------------------------------------------------------------

/*!
    @brief Streaming O(1)-RAM BVL3 chunked AES-256-GCM encryptor.
    @note Emits a 32-byte BVL3 header followed by exact 64 KiB authenticated frames.
          Each frame derives a unique per-chunk nonce from `base_iv_` and binds
          `(blob_name, chunk_index, is_final)` into its GCM AAD to prevent reordering,
          truncation, or cross-blob splicing.
*/
class Bvl3StreamEncryptor {
public:
    //! Writes the BVL3 header to `out` and initializes chunked AEAD state
    Bvl3StreamEncryptor(std::ostream& out, const SecretKey& dek, std::string_view blob_name);
    //! Cleanses internal key and plaintext staging buffers on destruction
    ~Bvl3StreamEncryptor();

    Bvl3StreamEncryptor(const Bvl3StreamEncryptor&) = delete;
    Bvl3StreamEncryptor& operator=(const Bvl3StreamEncryptor&) = delete;

    //! Feeds `len` plaintext bytes into the streaming encryptor, flushing full 64 KiB frames
    void write(const uint8_t* data, std::size_t len);

    /*!
        @brief Finalizes the BVL3 stream with a CSPRNG-padded terminal frame (`is_final = 1`).
        @return Total ciphertext bytes written to the output stream (header + all frames).
    */
    std::size_t finalize();

private:
    //! Encrypts and writes a single 64 KiB BVL3 frame to `out_`
    void flush_frame(const uint8_t* chunk_data, std::size_t chunk_len, bool is_final);

    std::ostream& out_;                         //!< Destination ciphertext stream
    SecretKey dek_;                             //!< Owned copy of the 256-bit DEK (cleansed on destroy)
    std::string blob_name_;                     //!< Blob identifier bound into per-frame AAD
    std::array<uint8_t, IV_LEN> base_iv_{};     //!< Random 96-bit base nonce from which frame IVs derive
    SecretBuffer pending_;                      //!< Plaintext staging buffer (up to `BVL3_MAX_CHUNK_PLAIN`)
    std::vector<uint8_t> frame_buf_;            //!< Reusable 64 KiB output frame buffer
    uint64_t chunk_index_ = 0;                  //!< Monotonic frame counter bound into nonce and AAD
    std::size_t total_written_ = 0;             //!< Cumulative bytes written to `out_`
    bool finalized_ = false;                    //!< True once `finalize()` has emitted the terminal frame
};

/*!
    @brief `std::streambuf` adapter over `Bvl3StreamEncryptor` for O(1)-RAM `std::ostream` encryption.
*/
class Bvl3EncryptingStreamBuf final : public std::streambuf {
public:
    //! Constructs a stream buffer encrypting writes into `out` under `dek` and `blob_name`
    Bvl3EncryptingStreamBuf(std::ostream& out, const SecretKey& dek, std::string_view blob_name);

    //! Finalizes the underlying BVL3 stream and returns total written bytes
    std::size_t finalize();

protected:
    //! Writes a single character to the underlying `Bvl3StreamEncryptor`
    int_type overflow(int_type ch) override;
    //! Writes a contiguous character sequence to the underlying `Bvl3StreamEncryptor`
    std::streamsize xsputn(const char* s, std::streamsize count) override;

private:
    Bvl3StreamEncryptor encryptor_; //!< Underlying chunked BVL3 AEAD encryptor
};

//! Streams all bytes from `in` through `Bvl3StreamEncryptor` into `out` and returns total written bytes
std::size_t encrypt_stream_bvl3(std::istream& in, std::ostream& out,
                                const SecretKey& dek, std::string_view blob_name);

/*!
    @brief Authenticates and decrypts a BVL3 chunked stream, delivering chunks to `on_chunk`.
    @param in        Input ciphertext stream positioned at the BVL3 header.
    @param total_len Total expected byte length of the ciphertext stream.
    @param dek       256-bit Data Encryption Key.
    @param blob_name Blob identifier expected in per-frame AAD.
    @param on_chunk  Callback invoked with each authenticated plaintext chunk.
    @throws std::runtime_error On header/frame tampering, truncation, or missing terminal frame.
    @note **Transactional streaming semantics**: Each 64 KiB frame is authenticated individually
          and passed to `on_chunk` BEFORE the terminal frame (`is_final == 1`) and EOF are verified.
          A corrupted or truncated later frame will throw AFTER earlier frames were delivered.
          Callers persisting output to disk MUST write to a temporary file and atomically rename
          only after this function returns without throwing (see `decrypt_stream_to_file_atomic()`).
*/
void decrypt_stream_bvl3(std::istream& in, std::size_t total_len,
                         const SecretKey& dek, std::string_view blob_name,
                         const std::function<void(std::string_view)>& on_chunk);

/*!
    @brief Auto-detects BVL3 (streaming chunked) vs BVL2 (legacy monolithic) and decrypts into `on_chunk`.
    @note Inherits the same per-frame streaming transactional semantics as `decrypt_stream_bvl3()`.
*/
void decrypt_stream_auto(std::istream& in, std::size_t total_len,
                         const SecretKey& dek, std::string_view blob_name,
                         const std::function<void(std::string_view)>& on_chunk);

/*!
    @brief Reference transactional staging helper for streaming decryption to disk.
    @param in          Input ciphertext stream (BVL2 or BVL3).
    @param total_len   Total expected byte length of the ciphertext stream.
    @param dek         256-bit Data Encryption Key.
    @param blob_name   Blob identifier expected in AAD.
    @param output_path Final destination path, created atomically only after full authentication.
    @note Streams `decrypt_stream_auto()` into a unique temporary file in `output_path`'s parent
          directory, atomically renames to `output_path` only after final EOF authentication succeeds,
          and unlinks the temporary file on any mid-stream authentication failure.
*/
void decrypt_stream_to_file_atomic(std::istream& in, std::size_t total_len,
                                   const SecretKey& dek, std::string_view blob_name,
                                   const std::filesystem::path& output_path);

// ----------------------------------------------------------------------------
// 2-of-3 XOR Erasure Coding & Raw File Helpers
// ----------------------------------------------------------------------------

//! Splits `blob` into 3 equal-sized shards (2 data halves + 1 XOR parity) tolerating any 1 shard loss
std::array<std::vector<uint8_t>, 3> erasure_split_2of3(const std::vector<uint8_t>& blob);

/*!
    @brief Reconstructs the original blob from any 2 non-empty shards of a 2-of-3 XOR split.
    @param s0            Data shard 0 (empty if unavailable).
    @param s1            Data shard 1 (empty if unavailable).
    @param s2            XOR parity shard 2 (empty if unavailable).
    @param original_size Exact original byte length before splitting.
    @return Reconstructed byte vector of length `original_size`.
    @throws std::runtime_error If fewer than 2 valid shards are supplied.
*/
std::vector<uint8_t> erasure_reconstruct_2of3(const std::vector<uint8_t>& s0,
                                              const std::vector<uint8_t>& s1,
                                              const std::vector<uint8_t>& s2,
                                              std::size_t original_size);

//! Writes raw bytes to `path` in binary mode
void write_bytes_to_file(const std::string& path, const std::vector<uint8_t>& data);
//! Reads an entire binary file from `path` into a byte vector
std::vector<uint8_t> read_bytes_from_file(const std::string& path);

} // namespace vault_crypto
