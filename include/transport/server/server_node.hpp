/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/server/server_node.hpp
    Purpose: Asynchronous mTLS 1.3 TCP listener, connection-cap guard, and ServerSession dispatcher.
*/

#ifndef P2P_SECURE_FILE_SHARING_SERVER_NODE_HPP
#define P2P_SECURE_FILE_SHARING_SERVER_NODE_HPP

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include "disk_budget.hpp"
#include "events.hpp"
#include "server_session.hpp"
#include "trust_store.hpp"

/*!
 * @brief RAII lease incrementing and decrementing the server's active connection counter.
 * @note Passed via `std::shared_ptr<void>` into each handshake and ServerSession so the slot is
 *       automatically released when the session or failed handshake finishes.
 */
class ConnectionSlot {
public:
    //! Acquires one connection slot by atomically incrementing `*counter`.
    explicit ConnectionSlot(std::shared_ptr<std::atomic<std::size_t>> counter)
        : counter_(std::move(counter)) { ++*counter_; }
    ConnectionSlot(const ConnectionSlot&) = delete;
    ConnectionSlot& operator=(const ConnectionSlot&) = delete;
    //! Releases the connection slot by atomically decrementing `*counter_`.
    ~ConnectionSlot() { --*counter_; }
private:
    std::shared_ptr<std::atomic<std::size_t>> counter_; //!< Shared atomic counter tracking active peer connections.
};

/*!
 * @brief Asynchronous mTLS 1.3 listener that accepts peers, enforces connection/handshake limits,
 *        and spawns a ServerSession per authenticated connection.
 */
class ServerNode : public std::enable_shared_from_this<ServerNode> {
public:
    //! TLS-wrapped TCP stream alias shared with ServerSession.
    using SSLStream = ServerSession::SSLStream;

    static constexpr std::size_t MAX_CONNECTIONS = 64;             //!< Hard upper bound on concurrent handshakes and active sessions.
    static constexpr std::chrono::seconds HANDSHAKE_TIMEOUT{10};   //!< Maximum time allowed for a peer to complete the TLS 1.3 handshake.

    /*!
     * @brief Binds a TCP IPv4 acceptor on `port` and configures trust and disk-budget state.
     * @param io_ctx      Boost.Asio I/O context driving the acceptor, timers, and sessions.
     * @param ssl_ctx     Server-side mTLS 1.3 SSL context verifying peer certificates.
     * @param port        TCP listening port (0 requests an OS-assigned ephemeral port).
     * @param save_dir    Directory where incoming verified files are written.
     * @param trust_store Optional TrustStore for mapping peer fingerprints to names (defaults to `identity::TRUST_FILE`).
     * @param events      Optional callbacks forwarded to each spawned ServerSession.
     */
    ServerNode(boost::asio::io_context& io_ctx,
               boost::asio::ssl::context& ssl_ctx,
               uint16_t port,
               std::filesystem::path save_dir,
               std::shared_ptr<trust::TrustStore> trust_store = nullptr,
               TransferEvents events = {});

    //! Returns the actual bound local TCP port (useful when constructed with port 0).
    [[nodiscard]] uint16_t port() const;

    //! Logs the listening endpoint and begins the asynchronous accept loop.
    void start();

private:
    //! Arms the next `async_accept`, dropping peers when `MAX_CONNECTIONS` is reached.
    void accept_next();

    /*!
     * @brief Acquires a ConnectionSlot, runs a bounded mTLS 1.3 server handshake, and spawns a ServerSession.
     * @param socket Newly accepted TCP/TLS stream to authenticate.
     */
    void handshake(const std::shared_ptr<SSLStream>& socket);

    boost::asio::io_context& io_ctx_;                        //!< Boost.Asio I/O context for acceptor and session sockets.
    boost::asio::ssl::context& ssl_ctx_;                     //!< Server mTLS 1.3 SSL context.
    boost::asio::ip::tcp::acceptor acceptor_;                //!< IPv4 TCP listening acceptor.
    std::filesystem::path save_dir_;                         //!< Destination directory for received files.
    std::shared_ptr<trust::TrustStore> trust_store_;         //!< Trust store used to display authenticated peer names.
    std::shared_ptr<std::atomic<std::size_t>> active_connections_ =
        std::make_shared<std::atomic<std::size_t>>(0);       //!< Current count of in-flight handshakes and active sessions.
    std::shared_ptr<DiskBudget> disk_budget_ = std::make_shared<DiskBudget>(); //!< Shared disk space reservation ledger across concurrent sessions.
    TransferEvents events_;                                  //!< Optional event callbacks copied into each ServerSession.
};

#endif // P2P_SECURE_FILE_SHARING_SERVER_NODE_HPP
