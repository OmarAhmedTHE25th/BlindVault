/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/control/control_client.hpp
    Purpose: Control-plane HTTP/WebSocket signaling client, Ed25519 UDP endpoint reflector verifier,
             and zero-knowledge fallback relay TCP-over-WebSocket bridge.
*/

#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace control_plane {

//! Parsed control-plane server endpoint components extracted from a URL.
struct ControlEndpoint {
    bool use_tls = false; //!< True for `https://` or `wss://` schemes; false for plaintext `http://` or `ws://`.
    std::string host;     //!< Hostname or IP literal (brackets stripped for IPv6).
    std::string port;     //!< Port string (defaults to "443" for TLS or "80" for plaintext).

    //! Formats the HTTP `Host` header value, omitting default ports (80/443).
    [[nodiscard]] std::string host_header() const;
};

//! Control-plane capabilities and UDP reflector metadata returned by `GET /api/v1/info`.
struct ServerInfo {
    std::string version;                       //!< Control-plane server software version string.
    std::uint16_t udp_reflector_port = 0;      //!< UDP port serving signed "BVST" endpoint reflection probes.
    std::string udp_reflector_public_key_b64;  //!< Base64-encoded 32-byte raw Ed25519 public key for verifying reflections.
    std::string udp_reflector_signature_alg;   //!< Signature algorithm identifier advertised by the server (e.g., Ed25519).
    std::size_t max_relay_frame_bytes = 65536; //!< Maximum binary WebSocket frame size accepted by `/ws/relay`.
};

//! Public IP and port observed by the UDP reflector and authenticated by its Ed25519 signature.
struct ReflectedEndpoint {
    std::string ip;              //!< Observed public IPv4 or IPv6 address string.
    std::uint16_t port = 0;      //!< Observed public UDP source port.
    std::uint64_t timestamp = 0; //!< Server-side Unix timestamp embedded in the signed reflection packet.
};

//! Reachability candidate advertised during invite creation, claiming, or ICE signaling.
struct EndpointHint {
    std::string host;          //!< Candidate IP address or hostname.
    std::uint16_t port = 0;    //!< Candidate listening port.
    std::string proto = "tcp"; //!< Transport protocol hint (typically `"tcp"`).
};

//! Invite code and expiration TTL returned after registering an invite with the control plane.
struct InviteResult {
    std::string code; //!< Short-lived invite code shared out-of-band with the peer.
    int ttl = 0;      //!< Time-to-live in seconds before the invite expires.
};

//! Peer identity, role, and endpoint hints returned when an invite is matched.
struct PeerMatch {
    std::string peer_fingerprint;        //!< Peer's SHA-256 hex SPKI fingerprint.
    std::vector<EndpointHint> endpoints; //!< Reachability candidates advertised by the matched peer.
    std::string role;                    //!< Assigned session role (e.g., `"initiator"` or `"responder"`).
};

//! Relay session credentials returned by `CREATE_RELAY` or received via `RELAY_INVITE`.
struct RelaySessionInfo {
    std::string session_id;       //!< Unique relay session identifier appended to `/ws/relay/{session_id}`.
    std::string token;            //!< Short-lived Bearer token authenticating the relay WebSocket upgrade.
    std::string from_fingerprint; //!< Initiator's SPKI fingerprint (populated on `RELAY_INVITE`).
};

/*!
 * @brief Parses `http://`, `https://`, `ws://`, or `wss://` control-plane URLs into host, port, and TLS flag.
 * @param url Control-plane base URL string.
 * @return Parsed ControlEndpoint with default ports applied when omitted.
 * @throws std::runtime_error If the scheme is unsupported or the host/port is malformed.
 */
ControlEndpoint parse_control_url(std::string_view url);

/*!
 * @brief Client for the BlindVault control-plane HTTP API, UDP reflector, and authenticated `/ws/control` channel.
 * @note Authenticates with an EC P-256 identity key via ECDSA-SHA256 challenge-response and automatically
 *       sends periodic `PING` keepalives while awaiting asynchronous control messages.
 */
class ControlClient {
public:
    /*!
     * @brief Loads the node's EC P-256 private key and prepares the control-plane endpoint configuration.
     * @param control_url       Base URL of the control-plane server (`http(s)://` or `ws(s)://`).
     * @param identity_key_path Path to the PEM-encoded EC P-256 identity private key.
     * @param key_passphrase    Optional passphrase decrypting an encrypted PEM private key.
     * @param ca_file           Optional custom CA bundle path for verifying TLS/WSS server certificates.
     * @throws std::runtime_error If the URL is invalid or the identity key cannot be loaded.
     */
    ControlClient(std::string control_url,
                  const std::filesystem::path& identity_key_path,
                  std::string key_passphrase = "",
                  std::string ca_file = "");

    //! Closes any active WebSocket session and releases resources.
    ~ControlClient();

    ControlClient(const ControlClient&) = delete;
    ControlClient& operator=(const ControlClient&) = delete;

    //! Returns the lowercase hex SHA-256 fingerprint of this node's EC P-256 SubjectPublicKeyInfo DER.
    [[nodiscard]] const std::string& fingerprint() const noexcept;

    //! Returns the negotiated WebSocket heartbeat interval in seconds.
    [[nodiscard]] int heartbeat_interval_sec() const noexcept;

    /*!
     * @brief Fetches `GET /api/v1/info` from `blindvault-control` to discover reflector and relay parameters.
     * @return Populated ServerInfo structure.
     * @throws std::runtime_error On network, TLS, HTTP non-2xx, or JSON parsing errors.
     */
    ServerInfo fetch_server_info();

    /*!
     * @brief Pure cryptographic verifier for `"BVST"` Ed25519 UDP reflection packets.
     * @param packet             Raw UDP datagram bytes received from the reflector.
     * @param ed25519_pubkey_b64 Base64-encoded 32-byte Ed25519 reflector public key.
     * @param expected_nonce     16-byte random nonce sent in the original probe.
     * @return Verified ReflectedEndpoint on success, or `std::nullopt` if malformed or signature fails.
     * @note Exposed as a static helper to enable deterministic unit testing without live sockets.
     */
    static std::optional<ReflectedEndpoint> verify_udp_reflection_packet(
        const std::vector<uint8_t>& packet,
        std::string_view ed25519_pubkey_b64,
        const std::array<uint8_t, 16>& expected_nonce);

    /*!
     * @brief Performs a best-effort UDP reflection probe to discover this node's external NAT endpoint.
     * @param info       ServerInfo containing the reflector port and Ed25519 public key.
     * @param local_port Local UDP port to bind (0 selects an ephemeral port).
     * @param timeout_ms Maximum wait duration in milliseconds before aborting.
     * @return Verified ReflectedEndpoint, or `std::nullopt` on timeout, unreachable UDP, or invalid reply.
     */
    std::optional<ReflectedEndpoint> probe_udp_endpoint(
        const ServerInfo& info,
        std::uint16_t local_port = 0,
        std::size_t timeout_ms = 2000);

    /*!
     * @brief Connects to `/ws/control` and executes the `HELLO -> CHALLENGE -> AUTH -> AUTH_OK` handshake.
     * @param observed Optional externally reflected endpoint to advertise in `HELLO`.
     * @throws std::runtime_error On connection failure, fingerprint mismatch, or `AUTH_FAILED`.
     */
    void connect_and_authenticate(
        const std::optional<ReflectedEndpoint>& observed = std::nullopt);

    //! Sends an explicit `PING` control frame and waits for a response.
    void send_ping();

    /*!
     * @brief Registers a new peer invite on the control plane with this node's candidate endpoints.
     * @param endpoints Reachability hints advertised to the claiming peer.
     * @return Invite code and TTL returned in `INVITE_CREATED`.
     */
    InviteResult create_invite(const std::vector<EndpointHint>& endpoints);

    /*!
     * @brief Claims an existing invite code and exchanges endpoint hints with the inviter.
     * @param code      Invite code received out-of-band.
     * @param endpoints Reachability hints advertised to the inviter.
     * @return Matched peer identity, role, and endpoint hints.
     */
    PeerMatch claim_invite(const std::string& code, const std::vector<EndpointHint>& endpoints);

    /*!
     * @brief Blocks (while sending heartbeats) until a peer claims our invite and `PEER_MATCHED` arrives.
     * @param timeout Maximum duration to wait before throwing.
     * @return Matched peer identity, role, and endpoint hints.
     */
    PeerMatch wait_for_peer_match(std::chrono::seconds timeout = std::chrono::seconds(120));

    //! Sends a `SIGNAL_OFFER` candidate message to the target peer via the control plane.
    void send_signal_offer(const std::string& target_fingerprint,
                           const std::string& session_id,
                           const std::string& host,
                           std::uint16_t port,
                           const std::string& proto = "tcp");

    //! Sends a `SIGNAL_ANSWER` candidate message to the target peer via the control plane.
    void send_signal_answer(const std::string& target_fingerprint,
                            const std::string& session_id,
                            const std::string& host,
                            std::uint16_t port,
                            const std::string& proto = "tcp");

    //! Sends a `HOLE_PUNCH_SYNC` coordination message for synchronized NAT traversal attempts.
    void send_hole_punch_sync(const std::string& target_fingerprint,
                              const std::string& stage,
                              double timestamp_sec = 0.0);

    /*!
     * @brief Requests a zero-knowledge fallback relay session for communicating with `target_fingerprint`.
     * @param target_fingerprint Target peer's SPKI fingerprint.
     * @return Session ID and Bearer token returned in `RELAY_CREATED`.
     */
    RelaySessionInfo create_relay(const std::string& target_fingerprint);

    /*!
     * @brief Blocks (while sending heartbeats) until a `RELAY_INVITE` arrives from the matched peer.
     * @param timeout Maximum duration to wait before throwing.
     * @return Relay session ID, Bearer token, and initiator fingerprint.
     */
    RelaySessionInfo wait_for_relay_invite(std::chrono::seconds timeout = std::chrono::seconds(30));

    /*!
     * @brief Probes whether a direct TCP connection can be established to a candidate endpoint within `timeout_ms`.
     * @param host       Candidate IP address or hostname.
     * @param port       Candidate TCP port.
     * @param timeout_ms Connection timeout in milliseconds.
     * @return True if TCP connect succeeded before timeout; false otherwise.
     */
    static bool try_direct_tcp_connect(const std::string& host,
                                       std::uint16_t port,
                                       std::size_t timeout_ms = 1500);

    //! Gracefully closes the `/ws/control` WebSocket stream if open.
    void close();

private:
    struct Impl;                 //!< PIMPL holding OpenSSL keys, Asio I/O context, and WebSocket stream state.
    std::unique_ptr<Impl> impl_; //!< Owning pointer to internal implementation details.
};

/*!
 * @brief Zero-knowledge fallback relay bridge tunneling opaque mTLS 1.3 TCP streams inside binary WebSocket frames.
 * @note The relay server only observes opaque TLS ciphertext; end-to-end peer authentication remains enforced
 *       by ClientNode and ServerNode.
 */
class RelayTcpBridge {
public:
    /*!
     * @brief Responder/server side: connects to `/ws/relay/{session_id}` with Bearer auth and pumps
     *        binary WebSocket frames bidirectionally to `127.0.0.1:local_server_port`.
     * @param control_url       Control-plane base URL.
     * @param session_id        Relay session identifier.
     * @param token             Bearer token authorizing the relay upgrade.
     * @param local_server_port Loopback TCP port of the local ServerNode.
     * @param ca_file           Optional custom CA bundle path for WSS verification.
     */
    static void bridge_to_local_server(const std::string& control_url,
                                       const std::string& session_id,
                                       const std::string& token,
                                       std::uint16_t local_server_port,
                                       const std::string& ca_file = "");

    /*!
     * @brief Initiator/client side: connects to `/ws/relay/{session_id}` and exposes a loopback TCP
     *        listener so ClientNode can establish a normal end-to-end mTLS 1.3 session inside it.
     */
    class LocalRelayProxy {
    public:
        /*!
         * @brief Binds an ephemeral `127.0.0.1` TCP listener, connects to the relay WebSocket,
         *        and spawns a background pump thread.
         * @param control_url Control-plane base URL.
         * @param session_id  Relay session identifier.
         * @param token       Bearer token authorizing the relay upgrade.
         * @param ca_file     Optional custom CA bundle path for WSS verification.
         */
        LocalRelayProxy(const std::string& control_url,
                        const std::string& session_id,
                        const std::string& token,
                        const std::string& ca_file = "");

        //! Stops the background proxy and joins the worker thread.
        ~LocalRelayProxy();

        LocalRelayProxy(const LocalRelayProxy&) = delete;
        LocalRelayProxy& operator=(const LocalRelayProxy&) = delete;

        //! Returns the ephemeral loopback TCP port that ClientNode should connect to.
        [[nodiscard]] std::uint16_t local_port() const noexcept;

        //! Blocks until the background relay pump thread finishes.
        void join();

        //! Signals the loopback listener, active socket, and WebSocket stream to cancel and shut down.
        void stop();

    private:
        struct Impl;                 //!< PIMPL holding the loopback acceptor, WebSocket stream, and worker thread.
        std::unique_ptr<Impl> impl_; //!< Owning pointer to proxy state.
    };
};

} // namespace control_plane
