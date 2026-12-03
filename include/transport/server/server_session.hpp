/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/server/server_session.hpp
    Purpose: Per-connection asynchronous receiver state machine validating, hashing, and atomically storing a file.
*/

#ifndef P2P_SECURE_FILE_SHARING_SERVER_SESSION_HPP
#define P2P_SECURE_FILE_SHARING_SERVER_SESSION_HPP

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/evp.h>

#include "disk_budget.hpp"
#include "events.hpp"
#include "file_streaming.hpp"
#include "protocol.hpp"

/*!
 * @brief Asynchronous state machine handling a single authenticated inbound file transfer.
 * @note Streams incoming payload bytes into a `<name>.part` staging file while computing an incremental
 *       SHA-256 digest; only promotes `.part` to the final filename after constant-time digest verification.
 *       Incomplete `.part` files are automatically deleted in the destructor.
 */
class ServerSession : public std::enable_shared_from_this<ServerSession> {
public:
    //! TLS-wrapped TCP stream handed over by ServerNode after mTLS authentication.
    using SSLStream = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;

    /*!
     * @brief Constructs a ServerSession for an already-authenticated mTLS stream.
     * @param socket          Authenticated mTLS 1.3 peer stream.
     * @param save_dir        Destination directory for staged and verified files.
     * @param connection_slot Type-erased RAII ConnectionSlot lease keeping the server slot occupied.
     * @param disk_budget     Shared DiskBudget ledger used to reserve free space before accepting bytes.
     * @param events          Optional callbacks for progress and completion notifications.
     */
    ServerSession(std::shared_ptr<SSLStream> socket,
                  std::filesystem::path save_dir,
                  std::shared_ptr<void> connection_slot,
                  std::shared_ptr<DiskBudget> disk_budget,
                  TransferEvents events = {});

    //! Cancels timers, reports incomplete transfers if needed, closes `.part`, and removes unverified staging files.
    ~ServerSession();

    //! Arms the 30-second inactivity watchdog and begins reading the 47-byte METADATA header.
    void start();

private:
    //! Arms or resets the 30-second inactivity watchdog that closes the socket on timeout.
    void start_timeout();
    //! Resets the inactivity watchdog after each completed async I/O step.
    void reset_timeout();

    //! Reads the initial 47-byte `PacketHeader` from the client.
    void read_header();
    //! Validates the METADATA header fields and allocates the buffer for the incoming filename.
    void handle_header();
    //! Reads the raw UTF-8 filename payload and sanitizes it against traversal/invalid characters.
    void read_filename();
    //! Checks collisions, reserves disk budget, opens the `.part` file, initializes SHA-256, and sends `AckStatus::READY`.
    void prepare_receive();
    //! Updates progress and reads the next chunk up to `min(remaining, CHUNK_SIZE)` until `remaining == 0`.
    void read_next_chunk();
    //! Writes `n` received bytes to `.part`, updates the SHA-256 digest and disk reservation, and loops.
    void handle_chunk(std::size_t n);
    //! Reads the trailing 47-byte `END_OF_FILE` sentinel header after all file bytes arrive.
    void read_eof_header();
    //! Finalizes the SHA-256 digest, compares in constant time, atomically renames `.part`, and sends final ACK.
    void finish_transfer();

    /*!
     * @brief Logs a rejection reason, transmits the corresponding `AckStatus`, and shuts down TLS.
     * @param status Wire-level error code sent to the client.
     * @param reason Human-readable diagnostic logged to stderr.
     */
    void reject(AckStatus status, const std::string& reason);

    //! Cancels the watchdog and performs an asynchronous TLS shutdown followed by TCP close.
    void shutdown_tls();

    /*!
     * @brief Sends a 47-byte `MessageType::ACK` header plus 1-byte `AckStatus` payload in a single scatter-gather write.
     * @param status  Status code to transmit.
     * @param on_sent Optional continuation invoked after the ACK is flushed.
     */
    void send_ack(AckStatus status, std::function<void()> on_sent = nullptr);

    //! Fires `events_.on_finished` at most once per session.
    void report_done(bool ok, const std::string& msg);

    std::shared_ptr<SSLStream> socket_;                                    //!< Authenticated mTLS 1.3 stream to the sender.
    boost::asio::steady_timer timer_;                                      //!< Per-step 30-second inactivity watchdog timer.
    std::filesystem::path final_path_;                                     //!< Final destination path after SHA-256 verification.
    std::filesystem::path temp_path_;                                      //!< Temporary `.part` staging path deleted on failure.
    std::ofstream part_file_;                                              //!< Binary output stream writing to `temp_path_`.
    std::vector<char> buffer_;                                             //!< Reusable receive buffer (`FileStreamer::CHUNK_SIZE`).
    uint64_t bytes_received_ = 0;                                          //!< Cumulative payload bytes written to `part_file_`.
    bool finished_ = false;                                                //!< True only after digest match and atomic rename succeed.
    FileStreamer::EVP_MD_CTX_ptr hash_ctx_{EVP_MD_CTX_new(), &EVP_MD_CTX_free}; //!< Incremental OpenSSL SHA-256 digest context.
    PacketHeader eof_header_{};                                            //!< Inbound 47-byte END_OF_FILE sentinel buffer.
    PacketHeader ack_header_{};                                            //!< Outbound 47-byte ACK header buffer.
    uint8_t ack_status_ = 0;                                               //!< Outbound 1-byte AckStatus payload buffer.
    std::filesystem::path save_dir_;                                       //!< Base directory for received files.
    PacketHeader header_{};                                                //!< Inbound 47-byte METADATA header buffer.
    std::string raw_name_;                                                 //!< Unsanitized filename bytes read from the wire.
    std::string safe_name_;                                                //!< Sanitized basename verified safe for local filesystem use.
    uint64_t file_size_ = 0;                                               //!< Declared total file size in bytes (host byte order).
    std::shared_ptr<void> connection_slot_;                                //!< RAII ConnectionSlot lease held for the session's lifetime.
    std::shared_ptr<DiskBudget> disk_budget_;                              //!< Shared disk-space budget manager.
    DiskBudget::Reservation reservation_;                                  //!< Active disk-space reservation decremented as bytes land.
    TransferEvents events_;                                                //!< Optional caller callbacks.
    int last_pct_ = -1;                                                    //!< Last rendered integer percentage (0..100) to avoid redundant logs.
    bool reported_ = false;                                                //!< Guard ensuring `report_done()` fires at most once.
};

#endif // P2P_SECURE_FILE_SHARING_SERVER_SESSION_HPP
