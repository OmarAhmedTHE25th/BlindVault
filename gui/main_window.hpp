/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: gui/main_window.hpp
    Purpose: Main Qt6 desktop window declaration providing the Bank Egress Gateway,
             Ed25519 Quorum Auditor & Cloud Proof, Cloud Vault & Node Trust, and live telemetry UI.
*/

#pragma once

#include <QMainWindow>
#include <QLineEdit>
#include <QPushButton>
#include <QProgressBar>
#include <QTextEdit>
#include <QTableWidget>
#include <QLabel>
#include <QFrame>
#include "network_bridge.hpp"

/*!
 * @brief Top-level desktop window for the BlindVault RegTech Gateway.
 *
 * Manages node identity bootstrapping (creation or passphrase unlock), hosts the three
 * operational workflow tabs alongside a live telemetry/audit log pane, and delegates all
 * blocking cryptographic and mTLS operations to `NetworkBridge`.
 */
class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    //! Constructs the main window, builds the UI, unlocks/creates node identity, and wires signals.
    explicit MainWindow(QWidget* parent = nullptr);

private slots:
    //! Opens a file picker to select an input banking transaction CSV.
    void onBrowseFile();

    //! Opens a directory picker for the local cloud object storage folder.
    void onBrowseSaveDir();

    //! Copies the node's raw SHA-256 certificate fingerprint to the system clipboard.
    void onCopyFingerprint() const;

    //! Clears all text in the live RegTech telemetry and security audit log pane.
    void onClearLog() const;

    //! Requests generation of a 10,000-row synthetic CBE transaction CSV batch.
    void onGenerateSynthetic();

    //! Validates inputs and triggers PII tokenization, BVL3 encryption, and mTLS offload.
    void onOffloadCsv();

    //! Validates cloud listener settings and starts the local mTLS vault receiver.
    void onStartServer();

    //! Prompts for an officer's Ed25519 `.pub` key file and imports it into the quorum store.
    void onImportOfficerPubKey();

    //! Requests a replay-proof Ed25519 signing challenge for the entered customer identifier.
    void onPrepareChallenge();

    //! Submits detached officer Ed25519 signatures to verify quorum and re-hydrate cloud records.
    void onAuditorSearch();

    //! Pins a peer's alias and SHA-256 certificate fingerprint into the local TrustStore.
    void onAddPeer();

    //! Revokes the currently selected peer from the local TrustStore allowlist.
    void onRemovePeer();

    //! Appends a backend log line to `log_pane_`.
    void onLogMessage(const QString& msg) const;

    //! Updates the egress progress bar and MB transfer counter during mTLS upload.
    void onTransferProgress(int percentage, quint64 transferred, quint64 total) const;

    //! Re-enables the offload button and displays final mTLS transfer status.
    void onTransferCompleted(bool success, const QString& status) const;

    //! Re-enables the generator button and populates the CSV path input with the generated file.
    void onSyntheticBatchReady(const QString& csvPath);

    //! Displays throughput, tokenization, padding, and erasure-shard telemetry after local encryption.
    void onOffloadTelemetryReady(quint64 records, quint64 piiTokenized, quint64 ipsMasked,
                                 quint64 paddedBytes, quint64 shardBytes,
                                 double elapsedMs, double recordsPerSec, const QString& blobName);

    //! Caches the active challenge nonce/expiry and displays offline officer signing instructions.
    void onReleaseChallengeReady(const QString& targetToken,
                                 const QString& challengeNonce,
                                 const QString& expiresUtc,
                                 const QString& challengeSummary,
                                 const QString& registeredOfficersSummary);

    //! Updates the quorum status label after importing an officer public key.
    void onOfficerPublicKeyImported(const QString& statusMessage);

    //! Populates the restored bank-view table and raw cloud ciphertext hex view after an auditor query.
    void onAuditorQueryCompleted(bool authorized, bool found, const QString& statusOrToken,
                                 const QString& restoredCsv, const QString& rawCloudHex);

    //! Reloads the pinned mTLS peer table from disk.
    void refreshPeerList() const;

    //! Updates cloud listener button and status label on server startup or failure.
    void onServerStatus(bool ok, const QString& message);

    //! Updates the inbound receive progress bar and status label during incoming mTLS transfers.
    void onReceiveProgress(int percentage, quint64 received, quint64 total);

    //! Displays the final outcome of an inbound cloud blob write.
    void onReceiveFinished(bool ok, const QString& message) const;

private:
    //! Constructs the top-level identity card, splitter, tab widget, and live audit log pane.
    void setupUi();

    //! Creates or unlocks the node's mTLS keypair/certificate via modal dialog and computes its fingerprint.
    bool initializeIdentity();

    //! Builds Tab 1: Bank Egress Gateway (endpoint config, CSV batch input, offload telemetry).
    QWidget* createEgressGatewayTab();

    //! Builds Tab 2: Quorum Auditor & Cloud Proof (Ed25519 challenge/signatures, restored table, hex view).
    QWidget* createAuditorTab();

    //! Builds Tab 3: Cloud Vault & Node Trust (local mTLS receiver simulator and peer fingerprint allowlist).
    QWidget* createCloudAndTrustTab();

    NetworkBridge* bridge_ = nullptr; //!< Non-owning QObject child managing Asio I/O and CPU pool workers

    // Identity widgets
    QString raw_fingerprint_;         //!< Unformatted 64-hex SHA-256 certificate fingerprint of this node
    QLabel* fp_label_ = nullptr;      //!< Displays colon-grouped node fingerprint in monospace box
    QPushButton* copy_fp_btn_ = nullptr; //!< Copies raw_fingerprint_ to clipboard

    // Tab 1: Bank Egress Gateway widgets
    QLineEdit* host_input_ = nullptr;          //!< Target untrusted cloud vault hostname or IP
    QLineEdit* port_input_ = nullptr;          //!< Target untrusted cloud vault TCP port
    QLineEdit* file_path_input_ = nullptr;     //!< Path to raw banking transaction CSV batch
    QPushButton* gen_synth_btn_ = nullptr;     //!< Triggers 10,000-row synthetic CBE batch generation
    QPushButton* send_btn_ = nullptr;          //!< Starts sanitize, pad, wrap, and mTLS offload pipeline
    QProgressBar* progress_bar_ = nullptr;     //!< Outbound mTLS transfer progress indicator
    QLabel* transfer_status_lbl_ = nullptr;    //!< Outbound transfer status and MB progress readout
    QLabel* telemetry_lbl_ = nullptr;          //!< Record count, PII/IP stats, and throughput readout
    QLabel* hardening_lbl_ = nullptr;          //!< Padded envelope size and erasure shard summary

    // Tab 2: Asymmetric Ed25519 Quorum Auditor & Cloud Proof widgets
    QLineEdit* auditor_query_input_ = nullptr;      //!< Customer name, National ID, IBAN, or TOK_ query input
    QPushButton* prep_challenge_btn_ = nullptr;     //!< Prepares replay-proof signing challenge for officers
    QPushButton* import_officer_pub_btn_ = nullptr; //!< Imports an officer Ed25519 `.pub` key
    QTextEdit* challenge_view_ = nullptr;           //!< Displays challenge tuple and offline CLI commands
    QLineEdit* officer1_id_input_ = nullptr;        //!< First approving officer identifier
    QLineEdit* officer1_sig_input_ = nullptr;       //!< First approving officer 128-hex Ed25519 signature
    QLineEdit* officer2_id_input_ = nullptr;        //!< Second approving officer identifier
    QLineEdit* officer2_sig_input_ = nullptr;       //!< Second approving officer 128-hex Ed25519 signature
    QPushButton* auditor_search_btn_ = nullptr;     //!< Verifies 2-of-3 quorum and re-hydrates records
    QLabel* auditor_token_lbl_ = nullptr;           //!< Displays quorum status, resolved token, or denial reason
    QTableWidget* auditor_table_ = nullptr;         //!< Renders decrypted, re-hydrated transaction rows
    QTextEdit* cloud_hex_view_ = nullptr;           //!< Displays raw hex dump of encrypted cloud ciphertext
    QString active_challenge_nonce_;                //!< Nonce from the most recently prepared release challenge
    QString active_challenge_expires_;              //!< UTC expiration timestamp of the active release challenge

    // Tab 3: Untrusted Cloud Vault & Peer Trust widgets
    QLineEdit* server_port_input_ = nullptr;    //!< Local mTLS cloud vault listener port
    QLineEdit* save_dir_input_ = nullptr;       //!< Local directory acting as the untrusted cloud bucket
    QPushButton* server_toggle_btn_ = nullptr;  //!< Starts the local cloud storage receiver
    QLabel* server_status_lbl_ = nullptr;       //!< Listener state and inbound receive status text
    QProgressBar* recv_progress_bar_ = nullptr; //!< Inbound mTLS receive progress indicator
    QTableWidget* peer_table_ = nullptr;        //!< Table of pinned peer aliases and SHA-256 fingerprints
    QLineEdit* peer_name_input_ = nullptr;      //!< Input for new peer alias to pin
    QLineEdit* peer_fp_input_ = nullptr;        //!< Input for new peer 64-hex SHA-256 fingerprint

    // Activity log
    QTextEdit* log_pane_ = nullptr;             //!< Read-only live RegTech telemetry and security audit log
};
