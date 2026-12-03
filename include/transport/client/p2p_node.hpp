/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/client/p2p_node.hpp
    Purpose: Dual-role P2P node facade combining a listening ServerNode with outbound ClientNode transfers.
*/

#ifndef P2P_SECURE_FILE_SHARING_P2P_NODE_HPP
#define P2P_SECURE_FILE_SHARING_P2P_NODE_HPP

#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <string>

#include "client_node.hpp"
#include "server_node.hpp"

/*!
 * @brief Unified peer-to-peer node capable of both receiving files via ServerNode
 *        and initiating outbound mTLS transfers via ClientNode using a local address book.
 */
class P2PNode {
public:
    /*!
     * @brief Constructs a P2PNode and initializes its underlying ServerNode listener.
     * @param io_ctx      Shared Boost.Asio I/O context for both server and client operations.
     * @param server_ctx  Server-side mTLS 1.3 SSL context.
     * @param client_ctx  Client-side mTLS 1.3 SSL context.
     * @param port        TCP port to bind the listener (0 lets the OS assign an ephemeral port).
     * @param save_dir    Directory where incoming verified files are stored.
     * @param trust_store Optional shared TrustStore for peer fingerprint resolution.
     */
    P2PNode(boost::asio::io_context& io_ctx,
            boost::asio::ssl::context& server_ctx,
            boost::asio::ssl::context& client_ctx,
            uint16_t port,
            const std::filesystem::path& save_dir,
            std::shared_ptr<trust::TrustStore> trust_store = nullptr)
        : io_ctx_(io_ctx),
          server_node_(std::make_shared<ServerNode>(io_ctx, server_ctx, port, save_dir, trust_store)),
          client_ctx_(client_ctx),
          trust_store_(std::move(trust_store)) {}

    //! Starts accepting inbound mTLS connections on the embedded ServerNode.
    void start() {
        server_node_->start();
    }

    //! Returns the actual bound TCP listening port of the embedded ServerNode.
    uint16_t listening_port() const {
        return server_node_->port();
    }

    /*!
     * @brief Sends a file to a named peer registered in the local address book.
     * @param peer_name Logical peer alias previously added via `add_peer()`.
     * @param file_path Local filesystem path of the file to transmit.
     */
    void send_file(const std::string& peer_name, const std::string& file_path) {
        auto it = address_book_.find(peer_name);
        if (it == address_book_.end()) {
            std::cerr << "[P2P] Peer " << peer_name << " not found in address book.\n";
            return;
        }
        send_file_to_addr(it->second.host, it->second.port, file_path);
    }

    /*!
     * @brief Spawns a transient ClientNode to send a file directly to a host and port.
     * @param host      Destination hostname or IP address.
     * @param port      Destination TCP port string.
     * @param file_path Local filesystem path of the file to transmit.
     */
    void send_file_to_addr(const std::string& host, const std::string& port, const std::string& file_path) {
        auto client = std::make_shared<ClientNode>(io_ctx_, client_ctx_, TransferEvents{}, trust_store_);
        client->send_file(port, host, file_path);
    }

    /*!
     * @brief Registers or updates a named peer entry in the local address book.
     * @param name Logical alias for the peer.
     * @param host Peer hostname or IP address.
     * @param port Peer TCP port string.
     */
    void add_peer(const std::string& name, const std::string& host, const std::string& port) {
        address_book_[name] = {host, port};
    }

private:
    //! Network address entry stored in the peer address book.
    struct PeerInfo {
        std::string host; //!< Peer hostname or IP address.
        std::string port; //!< Peer TCP port string.
    };

    boost::asio::io_context& io_ctx_;                //!< Shared I/O context for inbound and outbound sockets.
    std::shared_ptr<ServerNode> server_node_;        //!< Embedded listener handling incoming file transfers.
    boost::asio::ssl::context& client_ctx_;          //!< SSL context used when spawning outbound ClientNode instances.
    std::shared_ptr<trust::TrustStore> trust_store_; //!< Shared trust store for peer identity lookups.
    std::map<std::string, PeerInfo> address_book_;   //!< Map of peer aliases to their network endpoints.
};

#endif // P2P_SECURE_FILE_SHARING_P2P_NODE_HPP
