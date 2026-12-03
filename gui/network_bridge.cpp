/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: gui/network_bridge.cpp
    Purpose: Implementation of the Qt-to-Boost.Asio asynchronous bridge handling mTLS 1.3
             transfers, CPU-pool crypto/tokenization pipelines, and Ed25519 quorum verification.
*/

#include "network_bridge.hpp"
#include "tls_trust.hpp"
#include "identity.hpp"
#include <QStandardPaths>
#include <QDir>
#include <QStringList>
#include <filesystem>
#include <iostream>
#include <sstream>
#include "client_node.hpp"
#include "events.hpp"

//
// Internal Helpers
//

namespace {
/*!
 * @brief Resolves and ensures the writable application data directory for node identity files.
 * @return Platform-native filesystem path to the BlindVault AppData directory.
 * @throws std::runtime_error if the directory cannot be created.
 */
std::filesystem::path getIdentityDirectory() {
    const QString qPath = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (const QDir dir(qPath); !dir.exists() && !dir.mkpath(".")) {
        throw std::runtime_error("cannot create identity directory: " + qPath.toStdString());
    }
#ifdef _WIN32
    // Preserve full UTF-16 Windows paths via std::wstring
    return std::filesystem::path(qPath.toStdWString());
#else
    return {qPath.toStdString()};
#endif
}
} // namespace

//
// Lifecycle & Configuration
//

/*!
 * @brief Initializes the Asio I/O thread, CPU worker pool, TrustStore, GatewayEngine, and
 *        stdout/stderr log forwarding.
 * @param parent Optional Qt parent QObject.
 * @note Signals emitted from worker threads are automatically queued to the Qt GUI thread.
 */
NetworkBridge::NetworkBridge(QObject* parent)
    : QObject(parent),
      work_guard_(boost::asio::make_work_guard(io_ctx_)),
      cpu_pool_(std::max(2u, std::thread::hardware_concurrency())),
      trust_store_(std::make_shared<trust::TrustStore>(getIdentityDirectory() / identity::TRUST_FILE)),
      gateway_engine_(std::make_unique<vault_gateway::GatewayEngine>(getIdentityDirectory(), /*quorum_threshold=*/2)) {
    // Dedicated single-threaded Asio loop for non-blocking mTLS socket I/O
    worker_thread_ = std::thread([this]() {
        io_ctx_.run();
    });
    auto forward = [this](const std::string& line) {
        emit logMessage(QString::fromStdString(line));
    };
    // Tee stdout/stderr into the GUI activity log while keeping terminal output intact
    cout_fwd_ = std::make_unique<LineForwardBuf>(std::cout, forward);
    cerr_fwd_ = std::make_unique<LineForwardBuf>(std::cerr, forward);
}

/*!
 * @brief Gracefully shuts down the Asio I/O loop and CPU worker pool before member destruction.
 * @note Threads are joined before `gateway_engine_`, `trust_store_`, and `cout_fwd_`/`cerr_fwd_`
 *       are torn down to avoid use-after-free on queued callbacks.
 */
NetworkBridge::~NetworkBridge() {
    work_guard_.reset();
    io_ctx_.stop();
    if (worker_thread_.joinable()) {
        worker_thread_.join();
    }
    cpu_pool_.stop();
    cpu_pool_.join();
}

//! Stores the decrypted-identity passphrase for subsequent mTLS context initialization.
void NetworkBridge::setIdentityPassphrase(const QString& passphrase) {
    identity_passphrase_ = passphrase.toStdString();
}

//
// mTLS 1.3 Network Operations
//

/*!
 * @brief Starts the local mTLS 1.3 cloud storage receiver on the Asio I/O thread.
 * @param port    TCP port to bind the TLS 1.3 listener on.
 * @param saveDir Local filesystem directory where received ciphertext blobs are stored.
 */
void NetworkBridge::startServer(uint16_t port, const QString& saveDir) {
    // Post onto io_ctx_ so SSL context and ServerNode are created/owned on the network thread
    boost::asio::post(io_ctx_, [this, port, saveDir]() {
        try {
            server_ssl_ctx_ = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tlsv13_server);

            auto cert_file = getIdentityDirectory() / identity::CERT_FILE;
            auto key_file  = getIdentityDirectory() / identity::KEY_FILE;
            tls_trust::configure_server(*server_ssl_ctx_, trust_store_, cert_file, key_file, identity_passphrase_);

            TransferEvents events;
            events.on_finished = [this](bool ok, const std::string& msg) {
                emit receiveFinished(ok, QString::fromStdString(msg));
            };
            events.on_progress = [this](uint64_t done, uint64_t total) {
                const int pct = total ? static_cast<int>((done * 100) / total) : 100;
                emit receiveProgress(pct, done, total);
            };

            std::filesystem::path save_path = saveDir.toStdString();
            server_node_ = std::make_shared<ServerNode>(io_ctx_, *server_ssl_ctx_, port, save_path, trust_store_, std::move(events));
            server_node_->start();

            emit serverStatus(true, QString("Cloud Vault Node active on port %1 (storing BVL3/BVL2 ciphertext in '%2')")
                                        .arg(port).arg(saveDir));
        } catch (const std::exception& e) {
            emit logMessage(QString("[CLOUD NODE ERROR] %1").arg(e.what()));
            emit serverStatus(false, QString::fromStdString(e.what()));
        }
    });
}

/*!
 * @brief Streams an encrypted blob to a remote cloud vault node over mTLS 1.3.
 * @param host     Remote cloud node hostname or IP address.
 * @param port     Remote cloud node TCP port.
 * @param filePath Local path to the encrypted file to transmit.
 */
void NetworkBridge::sendFile(const QString& host, uint16_t port, const QString& filePath) {
    // Execute client TLS setup and async transfer on the dedicated Asio network thread
    boost::asio::post(io_ctx_, [this, host, port, filePath]() {
        try {
            client_ssl_ctx_ = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tlsv13_client);

            auto cert_file = getIdentityDirectory() / identity::CERT_FILE;
            auto key_file  = getIdentityDirectory() / identity::KEY_FILE;
            tls_trust::configure_client(*client_ssl_ctx_, trust_store_, cert_file, key_file, identity_passphrase_);

            TransferEvents events;
            events.on_progress = [this](uint64_t done, uint64_t total) {
                const int pct = total ? static_cast<int>((done * 100) / total) : 100;
                emit transferProgress(pct, done, total);
            };
            events.on_finished = [this](bool ok, const std::string& message) {
                emit transferCompleted(ok, QString::fromStdString(message));
            };
            events.on_peer = [this](const std::string& name, const std::string& fp) {
                emit peerAuthenticated(QString::fromStdString(name), QString::fromStdString(fp));
            };

            auto client = std::make_shared<ClientNode>(io_ctx_, *client_ssl_ctx_, std::move(events), trust_store_);
            emit logMessage(QString("[GATEWAY] Streaming 64KiB-aligned BVL3 blob %1 to Cloud Node %2:%3...")
                                .arg(filePath, host).arg(port));
            client->send_file(std::to_string(port), host.toStdString(), filePath.toStdString());
        } catch (const std::exception& e) {
            emit logMessage(QString("[GATEWAY ERROR] %1").arg(e.what()));
            emit transferCompleted(false, QString::fromStdString(e.what()));
        }
    });
}

//
// Hardened RegTech Egress Pipeline
//

/*!
 * @brief Generates a synthetic Egyptian banking CSV batch asynchronously on `cpu_pool_`.
 * @param rowCount Number of synthetic transaction rows to generate.
 */
void NetworkBridge::generateSyntheticBatch(quint64 rowCount) {
    boost::asio::post(cpu_pool_, [this, rowCount]() {
        try {
            std::filesystem::path path;
            {
                // Serialize access to gateway_engine_ across concurrent CPU pool tasks
                std::lock_guard<std::mutex> lock(gateway_mutex_);
                emit logMessage(QString("[GATEWAY] Generating %1 synthetic Egyptian banking transactions...").arg(rowCount));
                path = gateway_engine_->generate_synthetic_cbe_batch(static_cast<std::size_t>(rowCount));
            }
            emit logMessage(QString("[GATEWAY] Synthetic batch ready: %1").arg(QString::fromStdString(path.string())));
            emit syntheticBatchReady(QString::fromStdString(path.string()));
        } catch (const std::exception& e) {
            emit logMessage(QString("[GATEWAY ERROR] %1").arg(e.what()));
        }
    });
}

/*!
 * @brief Runs the full bank egress pipeline (PII tokenization, 64 KiB padding, AES-256-GCM BVL3
 *        encryption, RFC 3394 DEK wrapping, and 2-of-3 erasure coding) on `cpu_pool_`, then hands
 *        the resulting ciphertext artifact to `sendFile()` for mTLS upload.
 * @param host    Remote cloud vault hostname or IP address.
 * @param port    Remote cloud vault TCP port.
 * @param csvPath Local path to the raw banking transaction CSV.
 */
void NetworkBridge::ingestAndOffloadCsv(const QString& host, uint16_t port, const QString& csvPath) {
    boost::asio::post(cpu_pool_, [this, host, port, csvPath]() {
        try {
            emit logMessage("[GATEWAY] Hardened Egress (CPU Pool): Tokenizing -> Chunked BVL3 AEAD -> RFC 3394 DEK Wrap -> 2-of-3 Erasure Shards...");
            vault_gateway::OffloadArtifact artifact;
            {
                std::lock_guard<std::mutex> lock(gateway_mutex_);
                artifact = gateway_engine_->prepare_encrypted_offload(csvPath.toStdString());
            }

            emit logMessage(QString("[GATEWAY] Processed %1 records (%2 PII tokenized, %3 IPs masked) in %4 ms (%5 rec/s)")
                                .arg(artifact.stats.records_processed)
                                .arg(artifact.stats.pii_fields_tokenized)
                                .arg(artifact.stats.ips_masked)
                                .arg(artifact.elapsed_ms, 0, 'f', 2)
                                .arg(artifact.records_per_sec, 0, 'f', 0));
            emit logMessage(QString("[HARDENING] BVL3 Envelope: %1 bytes | 3x Erasure Shards (%2 bytes each) | DEK Wrapped & Cleansed from RAM")
                                .arg(artifact.padded_size_bytes)
                                .arg(artifact.erasure_shard_bytes));

            emit offloadTelemetryReady(
                artifact.stats.records_processed,
                artifact.stats.pii_fields_tokenized,
                artifact.stats.ips_masked,
                artifact.padded_size_bytes,
                artifact.erasure_shard_bytes,
                artifact.elapsed_ms,
                artifact.records_per_sec,
                QString::fromStdString(artifact.blob_name));

            // Hand off the encrypted blob to the Asio network thread for mTLS 1.3 streaming
            sendFile(host, port, QString::fromStdString(artifact.encrypted_file_path.string()));
        } catch (const std::exception& e) {
            emit logMessage(QString("[GATEWAY ERROR] %1").arg(e.what()));
            emit transferCompleted(false, QString::fromStdString(e.what()));
        }
    });
}

//
// Ed25519 Quorum & Auditor Operations
//

/*!
 * @brief Installs an officer's Ed25519 `.pub` key into the gateway's public-key-only directory
 *        and reloads the quorum verifier.
 * @param pubKeyPath Filesystem path to the officer's `.pub` public key file.
 */
void NetworkBridge::importOfficerPublicKey(const QString& pubKeyPath) {
    boost::asio::post(cpu_pool_, [this, pubKeyPath]() {
        try {
            const std::filesystem::path src(pubKeyPath.toStdString());
            // Enforce public-key-only hygiene: never accept private key files into the gateway
            if (!std::filesystem::exists(src) || src.extension() != ".pub") {
                throw std::runtime_error("Select a valid officer Ed25519 public key file (*.pub)");
            }
            std::vector<std::string> officers;
            {
                std::lock_guard<std::mutex> lock(gateway_mutex_);
                const auto dest = gateway_engine_->officer_pubkey_directory() / src.filename();
                std::filesystem::copy_file(src, dest, std::filesystem::copy_options::overwrite_existing);
                gateway_engine_->quorum_gate().reload_public_keys();
                officers = gateway_engine_->quorum_gate().registered_officers();
            }

            QStringList names;
            for (const auto& o : officers) names << QString::fromStdString(o);
            const QString summary = QString("Installed '%1' | Registered Officers (%2): %3")
                                        .arg(QString::fromStdString(src.stem().string()))
                                        .arg(officers.size())
                                        .arg(names.join(", "));
            emit logMessage("[QUORUM] " + summary);
            emit officerPublicKeyImported(summary);
        } catch (const std::exception& e) {
            emit logMessage(QString("[QUORUM ERROR] %1").arg(e.what()));
            emit officerPublicKeyImported(QString("Error: %1").arg(e.what()));
        }
    });
}

/*!
 * @brief Generates a fresh nonce and UTC expiry bound to the target token and candidate blobs,
 *        formatting offline `officer-sign` CLI commands for air-gapped compliance officers.
 * @param identifier Customer name, National ID, IBAN, or existing `TOK_...` token.
 */
void NetworkBridge::prepareReleaseChallenge(const QString& identifier) {
    boost::asio::post(cpu_pool_, [this, identifier]() {
        try {
            vault_gateway::ReleaseChallenge challenge;
            std::filesystem::path pub_dir;
            {
                std::lock_guard<std::mutex> lock(gateway_mutex_);
                challenge = gateway_engine_->prepare_release_challenge(identifier.toStdString());
                pub_dir = gateway_engine_->officer_pubkey_directory();
            }
            QStringList officerNames;
            for (const auto& id : challenge.registered_officers) {
                officerNames << QString::fromStdString(id);
            }
            const QString officersStr = officerNames.isEmpty()
                ? QString("None registered yet (import *.pub keys in %1)")
                      .arg(QString::fromStdString(pub_dir.string()))
                : officerNames.join(", ");

            std::ostringstream ss;
            ss << "Target Token: " << challenge.target_token << "\n"
               << "Challenge Nonce: " << challenge.challenge_nonce_hex << "\n"
               << "Expires (UTC): " << challenge.expires_utc << "\n";
            if (challenge.candidate_blobs.empty()) {
                ss << "Candidate Blobs: None matched (sign against blob_name=NONE, wrapped_dek_hex=NONE)\n"
                   << "CLI: BlindVault officer-sign <officer.priv> <officer_id> "
                   << challenge.target_token << " NONE NONE "
                   << challenge.challenge_nonce_hex << " " << challenge.expires_utc;
            } else {
                for (const auto& blob : challenge.candidate_blobs) {
                    ss << "Blob: " << blob.blob_name << "\n"
                       << "Wrapped DEK: " << blob.wrapped_dek_hex << "\n"
                       << "Offline Sign Command:\n"
                       << "  BlindVault officer-sign <officer.priv> <officer_id> "
                       << challenge.target_token << " " << blob.blob_name << " " << blob.wrapped_dek_hex
                       << " " << challenge.challenge_nonce_hex << " " << challenge.expires_utc << "\n";
                }
            }

            emit logMessage(QString("[QUORUM] Prepared replay-proof challenge (expires %1) for token %2 (%3 candidate blob(s))")
                                .arg(QString::fromStdString(challenge.expires_utc))
                                .arg(QString::fromStdString(challenge.target_token))
                                .arg(challenge.candidate_blobs.size()));
            emit releaseChallengeReady(
                QString::fromStdString(challenge.target_token),
                QString::fromStdString(challenge.challenge_nonce_hex),
                QString::fromStdString(challenge.expires_utc),
                QString::fromStdString(ss.str()),
                officersStr);
        } catch (const std::exception& e) {
            emit logMessage(QString("[QUORUM ERROR] %1").arg(e.what()));
        }
    });
}

/*!
 * @brief Verifies M-of-N detached Ed25519 officer signatures on `cpu_pool_`, unwraps the DEK,
 *        reconstructs from erasure shards if needed, and emits the re-hydrated CSV + cloud hex proof.
 * @param identifier        Customer identifier or `TOK_...` token to query.
 * @param cloudDir          Directory containing encrypted cloud vault blobs.
 * @param detachedApprovals Pairs of `(officer_id, 128-hex Ed25519 signature)`.
 * @param challengeNonce    Nonce from the active release challenge (prevents replay).
 * @param expiresUtc        UTC expiration timestamp bound into the signed payload.
 */
void NetworkBridge::queryAuditorRecords(const QString& identifier,
                                        const QString& cloudDir,
                                        const QList<QPair<QString, QString>>& detachedApprovals,
                                        const QString& challengeNonce,
                                        const QString& expiresUtc) {
    boost::asio::post(cpu_pool_, [this, identifier, cloudDir, detachedApprovals, challengeNonce, expiresUtc]() {
        try {
            std::vector<vault_index::OfficerApproval> approvals;
            approvals.reserve(static_cast<std::size_t>(detachedApprovals.size()));
            for (const auto& pair : detachedApprovals) {
                const std::string id = pair.first.trimmed().toStdString();
                const std::string sig = pair.second.trimmed().toStdString();
                if (!id.empty() && !sig.empty()) {
                    approvals.push_back(vault_index::OfficerApproval{id, sig});
                }
            }

            vault_gateway::AuditorQueryResult res;
            {
                std::lock_guard<std::mutex> lock(gateway_mutex_);
                res = gateway_engine_->auditor_query(
                    identifier.toStdString(),
                    cloudDir.toStdString(),
                    approvals,
                    challengeNonce.toStdString(),
                    expiresUtc.toStdString());
            }
            if (!res.authorized) {
                emit logMessage(QString("[SECURITY BLOCK] %1").arg(QString::fromStdString(res.denial_reason)));
                emit auditorQueryCompleted(false, false, QString::fromStdString(res.denial_reason), "", "");
                return;
            }

            if (res.recovered_from_shards) {
                emit logMessage("[RECOVERY] Primary cloud blob missing/corrupted — reconstructed seamlessly via 2-of-3 erasure shards (SHARD_RECOVERY logged).");
            }
            if (res.found) {
                emit logMessage(QString("[AUDITOR] Ed25519 Quorum Verified! Unwrapped DEK via RFC 3394 & re-hydrated %1.")
                                    .arg(QString::fromStdString(res.matched_token)));
            } else {
                emit logMessage(QString("[AUDITOR] Ed25519 Quorum Verified, no archived blobs matched '%1' (token: %2).")
                                    .arg(identifier, QString::fromStdString(res.matched_token)));
            }

            emit auditorQueryCompleted(
                true,
                res.found,
                QString::fromStdString(res.matched_token),
                QString::fromStdString(res.restored_csv),
                QString::fromStdString(res.raw_cloud_hex_preview));
        } catch (const std::exception& e) {
            emit logMessage(QString("[AUDITOR ERROR] %1").arg(e.what()));
        }
    });
}
