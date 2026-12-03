/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/security/tls_trust.hpp
    Purpose: Mutual-TLS (mTLS) context configuration and certificate fingerprint pinning against the peer trust store.
*/

#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <boost/asio/ssl.hpp>

#include "trust_store.hpp"

namespace tls_trust {

//! Outcome of evaluating a peer's TLS certificate during handshake verification.
enum class PeerVerdict {
    Trusted,        //!< Valid self-signed leaf certificate whose SHA-256 fingerprint is in the trust store.
    UnknownPeer,    //!< Well-formed self-signed certificate, but its fingerprint is not in the trust store.
    BadCertificate  //!< Rejected due to non-zero chain depth or an unacceptable OpenSSL verification error (e.g., expired).
};

/*!
 * @brief Evaluate whether a peer's presented certificate should be trusted.
 * @param depth OpenSSL certificate chain depth (must be 0; only single self-signed certificates are accepted).
 * @param openssl_error OpenSSL `X509_V_*` error code for the current certificate.
 * @param fingerprint Normalized 64-character lowercase hex SHA-256 fingerprint of the certificate.
 * @param store Trust store queried to determine whether `fingerprint` is authorized.
 * @return `PeerVerdict::Trusted`, `PeerVerdict::UnknownPeer`, or `PeerVerdict::BadCertificate`.
 */
PeerVerdict judge_peer(int depth, int openssl_error, const std::string& fingerprint,
                       const trust::TrustStore& store);

/*!
 * @brief Build a Boost.Asio SSL verify callback that enforces fingerprint pinning via `store`.
 * @param store Shared trust store checked on every handshake.
 * @param log_prefix Prefix prepended to diagnostic messages on stderr (e.g., `"[SERVER]"` or `"[CLIENT]"`).
 * @param peer_word Human-readable role of the remote peer (e.g., `"sender"` or `"receiver"`).
 * @return Verification callback suitable for `boost::asio::ssl::context::set_verify_callback`.
 * @note Exceptions are caught internally so they never unwind across the OpenSSL C ABI boundary.
 */
std::function<bool(bool, boost::asio::ssl::verify_context&)>
make_verifier(const std::shared_ptr<trust::TrustStore>& store,
              const std::string& log_prefix,
              const std::string& peer_word);

//! Load the default local identity (`identity.crt` / `identity.key`) into `context`, prompting for a passphrase if needed.
void load_identity(boost::asio::ssl::context& context);

/*!
 * @brief Load a specific PEM certificate and private key from disk into `context` using an explicit passphrase.
 * @param context Target Boost.Asio SSL context.
 * @param cert_file Path to the PEM certificate file.
 * @param key_file Path to the PEM private key file.
 * @param passphrase Passphrase for decrypting `key_file` (empty string if unencrypted).
 */
void load_identity(boost::asio::ssl::context& context,
                   const std::filesystem::path& cert_file,
                   const std::filesystem::path& key_file,
                   const std::string& passphrase = "");

//! Configure a server SSL context with the default local identity and mandatory mTLS client certificate pinning.
void configure_server(boost::asio::ssl::context& context,
                      const std::shared_ptr<trust::TrustStore>& store);

//! Configure a server SSL context with explicit identity files, passphrase, and mandatory mTLS client certificate pinning.
void configure_server(boost::asio::ssl::context& context,
                      const std::shared_ptr<trust::TrustStore>& store,
                      const std::filesystem::path& cert_file,
                      const std::filesystem::path& key_file,
                      const std::string& passphrase);

//! Configure a client SSL context with the default local identity and mTLS server certificate pinning.
void configure_client(boost::asio::ssl::context& context,
                      const std::shared_ptr<trust::TrustStore>& store);

//! Configure a client SSL context with explicit identity files, passphrase, and mTLS server certificate pinning.
void configure_client(boost::asio::ssl::context& context,
                      const std::shared_ptr<trust::TrustStore>& store,
                      const std::filesystem::path& cert_file,
                      const std::filesystem::path& key_file,
                      const std::string& passphrase);

} // namespace tls_trust
