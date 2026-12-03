/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/client/client_node.hpp
    Purpose: Asynchronous mTLS 1.3 file-transfer client state machine.
*/

#pragma once

#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include "events.hpp"
#include "protocol.hpp"
#include "trust_store.hpp"

/*!
 * @brief Asynchronous mTLS 1.3 sender that streams a single file to a remote ServerNode.
 * @note Managed via std::shared_ptr; each async operation captures shared_from_this() to keep
 *       the transfer state alive until completion, error, or inactivity timeout.
 */
class ClientNode : public std::enable_shared_from_this<ClientNode> {
public:
    //! TLS-wrapped TCP stream used for the peer connection.
    using SSLStream = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;

    /*!
     * @brief Constructs a ClientNode bound to the supplied I/O and SSL contexts.
     * @param io_ctx  Boost.Asio I/O context driving sockets, resolver, and timers.
     * @param ssl_ctx Configured client mTLS 1.3 context presenting this node's identity.
     * @param events  Optional callbacks for logs, progress, peer identity, and completion.
     * @param store   Optional TrustStore for resolving the receiver's fingerprint to a friendly name.
     */
    ClientNode(boost::asio::io_context& io_ctx,
               boost::asio::ssl::context& ssl_ctx,
               TransferEvents events = {},
               std::shared_ptr<trust::TrustStore> store = nullptr);

    /*!
     * @brief Initiates an asynchronous file transfer to the specified receiver endpoint.
     * @param port      Destination TCP port (numeric string or service name).
     * @param host      Destination hostname or IP address.
     * @param file_path Local filesystem path of the file to send.
     */
    void send_file(const std::string& port, const std::string& host, const std::string& file_path);

    //! Returns true once the receiver has verified the SHA-256 digest and acknowledged OK.
    [[nodiscard]] bool succeeded() const noexcept { return succeeded_; }

private:
    //! Emits a `[CLIENT]` prefixed log line to stdout/stderr and forwards it to `events_.on_log`.
    void log(const std::string& msg, bool error = false);

    /*!
     * @brief Idempotently terminates the transfer, cancels timers, closes the socket, and fires `on_finished`.
     * @param reason Human-readable failure explanation (ignored when `succeeded_` is true).
     */
    void finish(const std::string& reason = "");

    /*!
     * @brief Detects TLS "unknown ca" alerts indicating the receiver does not trust this client's certificate.
     * @param ec Error code from a TLS read or write operation.
     * @return True if the error was handled as an untrusted-peer rejection and the transfer was finished.
     */
    bool handle_unknown_ca(const boost::system::error_code& ec);

    //! Arms or resets the 30-second per-operation inactivity watchdog timer.
    void arm_timeout();
    //! Starts the initial inactivity timeout before name resolution.
    void start_timeout() { arm_timeout(); }
    //! Resets the inactivity timeout after each completed async step.
    void reset_timeout() { arm_timeout(); }

    //! Connects the underlying TCP socket to the resolved receiver endpoints.
    void connect(const boost::asio::ip::tcp::resolver::results_type& endpoints);
    //! Performs the client-side mTLS 1.3 handshake and logs/reports the verified peer certificate.
    void handshake();
    //! Computes file size and SHA-256 hash, populates `header_`, and transmits the 47-byte METADATA header.
    void prepare_and_send_header();
    //! Sends the UTF-8 filename payload and awaits the receiver's READY/rejection ACK.
    void send_filename_payload();

    /*!
     * @brief Reads a 47-byte ACK header followed by its 1-byte AckStatus payload.
     * @param handler Callback invoked with the decoded AckStatus on success.
     */
    void read_reply(std::function<void(AckStatus)> handler);

    //! Opens the local file in binary mode, allocates the chunk buffer, and begins streaming.
    void open_file_and_stream();
    //! Updates the console progress bar and invokes `events_.on_progress`.
    void report_progress();
    //! Reads the next 64 KiB chunk from disk and writes it asynchronously over TLS.
    void stream_next_chunk();
    //! Sends the 47-byte END_OF_FILE sentinel header and awaits the receiver's final verification ACK.
    void send_end_of_file_signal();

    boost::asio::steady_timer timer_;                 //!< Inactivity watchdog timer (30s per step).
    boost::asio::ip::tcp::resolver resolver_;         //!< Async DNS/host resolver for the target peer.
    SSLStream ssl_socket_;                            //!< Mutual-TLS 1.3 stream to the receiver.
    TransferEvents events_;                           //!< Optional caller callbacks for UI/CLI integration.
    std::shared_ptr<trust::TrustStore> store_;        //!< Optional trust store for peer name lookup.

    std::string file_name_;                           //!< Base filename sent in the METADATA payload.
    std::string file_path_;                           //!< Full local path of the source file.
    PacketHeader header_{};                           //!< Outbound 47-byte METADATA header buffer.
    PacketHeader eof_header_{};                       //!< Outbound 47-byte END_OF_FILE header buffer.
    PacketHeader ack_header_{};                       //!< Inbound 47-byte ACK header buffer.
    uint8_t ack_status_ = 0;                          //!< Inbound 1-byte AckStatus payload buffer.
    std::ifstream file_stream_;                       //!< Binary input stream reading the source file.
    std::vector<char> buffer_;                        //!< Reusable chunk buffer (`FileStreamer::CHUNK_SIZE`).
    uint64_t total_size_ = 0;                         //!< Total source file size in bytes.
    uint64_t bytes_sent_ = 0;                         //!< Cumulative payload bytes transmitted so far.
    int last_progress_ = -1;                          //!< Last rendered integer percentage (0..100) to avoid redundant output.
    bool succeeded_ = false;                          //!< True only after receiving `AckStatus::OK`.
    bool done_ = false;                               //!< Guard ensuring `finish()` executes at most once.
};
