/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/security/identity.hpp
    Purpose: Self-signed EC P-256 node identity generation, key verification, and SHA-256 certificate fingerprinting.
*/

#pragma once

#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <openssl/bio.h>
#include <openssl/x509.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "OpenSSL 3.0 or newer is required"
#endif

namespace identity {

inline constexpr const char* CERT_FILE  = "identity.crt";      //!< Default filename for the node's self-signed X.509 certificate.
inline constexpr const char* KEY_FILE   = "identity.key";      //!< Default filename for the node's EC private key.
inline constexpr const char* TRUST_FILE = "trusted_peers.txt"; //!< Default filename for the peer trust list.

namespace detail {
using FilePtr = std::unique_ptr<FILE, int (*)(FILE*)>; //!< RAII wrapper around a C `FILE*` stream.
using BioPtr  = std::unique_ptr<BIO, int (*)(BIO*)>;   //!< RAII wrapper around an OpenSSL `BIO*`.

//! Open a file for writing with owner-only permissions (0600 on POSIX).
FILE* open_private_file(const std::filesystem::path& path);

//! Read an entire file into a binary `std::string`, throwing `std::runtime_error` on failure.
std::string read_file(const std::filesystem::path& path);

//! Atomically write `bytes` to `path` with restricted permissions, flushing and checking all I/O errors.
void write_private_file(const std::filesystem::path& path, const std::string& bytes);

//! Extract the serialized byte contents from an OpenSSL memory `BIO`.
std::string bio_contents(BIO* bio);
} // namespace detail

/*!
 * @brief Compute the SHA-256 fingerprint of an in-memory X.509 certificate's DER encoding.
 * @param cert Non-null OpenSSL X.509 certificate pointer.
 * @return 64 lowercase hexadecimal characters representing the 32-byte SHA-256 digest.
 * @throws std::runtime_error if `cert` is null or digest computation fails.
 */
std::string fingerprint_of(const X509* cert);

/*!
 * @brief Load a PEM-encoded X.509 certificate from disk and return its SHA-256 fingerprint.
 * @param cert_path Path to the PEM certificate file.
 * @return 64 lowercase hexadecimal characters.
 * @throws std::runtime_error if the file cannot be read or is not a valid PEM certificate.
 */
std::string fingerprint_of_file(const std::filesystem::path& cert_path);

/*!
 * @brief Check whether a PEM private key file can be decrypted and parsed with `passphrase`.
 * @param key_path Path to the PEM private key file.
 * @param passphrase Decryption passphrase (empty string for an unencrypted key).
 * @return `true` if the key loads successfully, `false` otherwise (never throws).
 */
bool private_key_loads(const std::filesystem::path& key_path, const std::string& passphrase);

/*!
 * @brief Generate a new EC P-256 keypair and self-signed X.509v3 certificate valid for 10 years.
 * @param cert_path Destination path for the PEM certificate.
 * @param key_path Destination path for the PEM private key (written with 0600 permissions on POSIX).
 * @param common_name Subject/issuer Common Name (CN), 1 to 64 bytes.
 * @param passphrase Optional AES-256-CBC passphrase to encrypt the private key (empty = unencrypted).
 * @param overwrite If `false`, throws when either output file already exists to prevent accidental identity rotation.
 * @throws std::runtime_error on validation, cryptographic, or filesystem failure (rolls back temp files on error).
 */
void generate(const std::filesystem::path& cert_path, const std::filesystem::path& key_path,
              const std::string& common_name, const std::string& passphrase = "",
              bool overwrite = false);

} // namespace identity
