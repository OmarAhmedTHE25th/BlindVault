/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: gui/network_bridge.hpp
    Purpose: Qt-to-Boost.Asio asynchronous bridge decoupling the GUI thread from mTLS 1.3
             network I/O and CPU-intensive tokenization, encryption, and quorum verification.
*/

#pragma once
#include <QObject>
#include <QString>
#include <QList>
#include <QPair>
#include <thread>
#include <memory>
#include <mutex>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include "trust_store.hpp"
#include "server_node.hpp"
#include "client_node.hpp"
#include "vault_gateway.hpp"
#include "log_redirect.hpp"

/*!
 * @brief Asynchronous bridge between the Qt GUI thread and BlindVault's backend engines.
 *
 * Owns a dedicated Boost.Asio `io_context` thread for mTLS 1.3 socket I/O and a separate
 * `boost::asio::thread_pool` for CPU-bound CSV tokenization, AES-256-GCM encryption, erasure
 * coding, and Ed25519 quorum verification. All results are marshaled back to the UI via Qt
 * signals (queued automatically across thread boundaries).
 */
class NetworkBridge : public QObject {
    Q_OBJECT
public:
    //! Constructs the bridge, initializes TrustStore and GatewayEngine, and starts worker threads.
    explicit NetworkBridge(QObject* parent = nullptr);

    //! Stops the Asio I/O loop and CPU thread pool cleanly before destroying backend state.
    ~NetworkBridge() override;

    //! Stores the unlocked node identity passphrase used to load private keys for mTLS contexts.
    void setIdentityPassphrase(const QString& passphrase);

    //! Starts the local mTLS 1.3 cloud vault receiver on @p port writing blobs to @p saveDir.
    void startServer(uint16_t port, const QString& saveDir);

    //! Streams an encrypted file over mTLS 1.3 to the remote vault node at @p host:@p port.
    void sendFile(const QString& host, uint16_t port, const QString& filePath);

    // BlindVault Hardened RegTech Pipeline Methods

    //! Generates a synthetic Egyptian banking CSV batch of @p rowCount records on the CPU pool.
    void generateSyntheticBatch(quint64 rowCount);

    //! Tokenizes PII, encrypts into a 64 KiB-padded BVL3 envelope, generates erasure shards, and offloads via mTLS.
    void ingestAndOffloadCsv(const QString& host, uint16_t port, const QString& csvPath);

    //! Builds a time-bounded, nonce-protected signing challenge for offline Ed25519 compliance officers.
    void prepareReleaseChallenge(const QString& identifier);

    //! Copies an officer's `.pub` Ed25519 key into the gateway's public-key-only directory and reloads quorum keys.
    void importOfficerPublicKey(const QString& pubKeyPath);

    //! Verifies detached Ed25519 officer signatures and re-hydrates matching encrypted blobs from @p cloudDir.
    void queryAuditorRecords(const QString& identifier,
                             const QString& cloudDir,
                             const QList<QPair<QString, QString>>& detachedApprovals,
                             const QString& challengeNonce,
                             const QString& expiresUtc);

signals:
    //! Emitted whenever a backend log line or intercepted stdout/stderr line is ready for display.
    void logMessage(const QString& msg);

    //! Emitted periodically during outbound mTLS file streaming.
    void transferProgress(int percentage, quint64 transferred, quint64 total);

    //! Emitted when an outbound mTLS transfer finishes or fails.
    void transferCompleted(bool success, const QString& status);

    //! Emitted when a remote peer's certificate fingerprint is verified against the TrustStore.
    void peerAuthenticated(const QString& name, const QString& fingerprint);

    //! Emitted when the local cloud vault receiver starts or encounters a bind/TLS error.
    void serverStatus(bool ok, const QString& message);

    //! Emitted periodically while the local cloud vault receiver is writing an incoming blob.
    void receiveProgress(int percentage, quint64 received, quint64 total);

    //! Emitted when an inbound mTLS transfer completes or fails.
    void receiveFinished(bool ok, const QString& message);

    // BlindVault Hardened RegTech Signals

    //! Emitted with the generated CSV path once synthetic batch creation finishes.
    void syntheticBatchReady(const QString& csvPath);

    //! Emitted with sanitization, padding, erasure-shard, and throughput metrics before mTLS upload.
    void offloadTelemetryReady(quint64 records, quint64 piiTokenized, quint64 ipsMasked,
                               quint64 paddedBytes, quint64 shardBytes,
                               double elapsedMs, double recordsPerSec, const QString& blobName);

    //! Emitted with the prepared challenge tuple and offline CLI signing instructions.
    void releaseChallengeReady(const QString& targetToken,
                               const QString& challengeNonce,
                               const QString& expiresUtc,
                               const QString& challengeSummary,
                               const QString& registeredOfficersSummary);

    //! Emitted after attempting to install an officer Ed25519 `.pub` key.
    void officerPublicKeyImported(const QString& statusMessage);

    //! Emitted when an auditor quorum query finishes (either denied or verified with restored CSV and raw hex proof).
    void auditorQueryCompleted(bool authorized, bool found, const QString& statusOrToken,
                               const QString& restoredCsv, const QString& rawCloudHex);

private:
    boost::asio::io_context io_ctx_;                                                      //!< Single-threaded Asio event loop for mTLS socket I/O
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work_guard_; //!< Keeps io_ctx_ alive while idle
    std::thread worker_thread_;                                                           //!< Background thread executing io_ctx_.run()
    boost::asio::thread_pool cpu_pool_;                                                   //!< Worker pool for CPU-bound crypto, tokenization, and erasure coding
    std::mutex gateway_mutex_;                                                            //!< Serializes access to gateway_engine_ across cpu_pool_ tasks

    std::shared_ptr<trust::TrustStore> trust_store_;                                      //!< Pinned mTLS SHA-256 certificate allowlist
    std::unique_ptr<vault_gateway::GatewayEngine> gateway_engine_;                        //!< Core tokenization, encryption, and quorum engine
    std::string identity_passphrase_;                                                     //!< Passphrase for unlocking the local node's TLS private key
    std::unique_ptr<boost::asio::ssl::context> server_ssl_ctx_;                           //!< TLS 1.3 server SSL context for the local cloud simulator
    std::unique_ptr<boost::asio::ssl::context> client_ssl_ctx_;                           //!< TLS 1.3 client SSL context for outbound gateway uploads
    std::shared_ptr<ServerNode> server_node_;                                             //!< Active local mTLS cloud vault receiver instance
    std::unique_ptr<LineForwardBuf> cout_fwd_;                                            //!< Redirects std::cout lines to logMessage()
    std::unique_ptr<LineForwardBuf> cerr_fwd_;                                            //!< Redirects std::cerr lines to logMessage()
};
