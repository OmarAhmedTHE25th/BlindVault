/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: src/transport/server_session.cpp
    Purpose: Implementation of per-connection file reception, disk-budget staging, and SHA-256 verification.
*/

#include "server_session.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <boost/endian/conversion.hpp>
#include <openssl/crypto.h>

#include "validation.hpp"

namespace net = boost::asio;
namespace fs = std::filesystem;

//
// Lifecycle & Timeout Watchdog
//

ServerSession::ServerSession(std::shared_ptr<SSLStream> socket,
                             fs::path save_dir,
                             std::shared_ptr<void> connection_slot,
                             std::shared_ptr<DiskBudget> disk_budget,
                             TransferEvents events)
    : socket_(std::move(socket)),
      timer_(socket_->get_executor()),
      save_dir_(std::move(save_dir)),
      connection_slot_(std::move(connection_slot)),
      disk_budget_(std::move(disk_budget)),
      events_(std::move(events)) {}

ServerSession::~ServerSession() {
    // Guarantee callers receive a terminal event even if the peer dropped mid-transfer
    if (!safe_name_.empty())
        report_done(finished_, finished_ ? final_path_.string()
                                         : "Transfer of '" + safe_name_ + "' did not complete");
    timer_.cancel();
    if (part_file_.is_open()) part_file_.close();
    // Clean up any unverified or truncated .part staging file on failure
    if (!temp_path_.empty() && !finished_) {
        std::error_code ec;
        fs::remove(temp_path_, ec);
    }
}

void ServerSession::start() {
    start_timeout();
    read_header();
}

void ServerSession::start_timeout() {
    timer_.expires_after(std::chrono::seconds(30));
    timer_.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
        if (!ec) {
            std::cerr << "[SERVER] Session timed out\n";
            boost::system::error_code ignored_ec;
            self->socket_->lowest_layer().close(ignored_ec);
        }
    });
}

void ServerSession::reset_timeout() {
    start_timeout();
}

//
// Metadata Validation & Staging Setup
//

void ServerSession::read_header() {
    net::async_read(*socket_, net::buffer(&header_, sizeof(PacketHeader)),
        [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
            if (ec) {
                if (ec != net::error::operation_aborted)
                    std::cerr << "[SERVER ERROR] failed to read header: " << ec.message() << "\n";
                return;
            }
            self->reset_timeout();
            self->handle_header();
        });
}

void ServerSession::handle_header() {
    // Validate packet type, filename length bounds, and max file size before allocating buffers
    const AckStatus verdict = validation::check_metadata_header(header_);
    if (verdict != AckStatus::READY) {
        reject(verdict, describe(verdict));
        return;
    }
    file_size_ = boost::endian::big_to_native(header_.total_file_size);
    const uint16_t filename_len = boost::endian::big_to_native(header_.filename_len);

    std::cout << "[SERVER] Header OK. Filename length: " << filename_len
              << ", file size: " << file_size_ << " bytes" << "\n";
    raw_name_.resize(filename_len);
    read_filename();
}

void ServerSession::read_filename() {
    net::async_read(*socket_, net::buffer(raw_name_),
        [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
            if (ec) {
                if (ec != net::error::operation_aborted)
                    std::cerr << "[SERVER ERROR] Failed to read filename: " << ec.message() << "\n";
                return;
            }
            self->reset_timeout();
            // Reject path traversal, control characters, or platform-reserved names
            if (!validation::sanitize_file_name(self->raw_name_, self->safe_name_)) {
                self->reject(AckStatus::UNSAFE_FILENAME, "Unsafe Filename");
                return;
            }
            std::cout << "[SERVER] Incoming file: " << self->safe_name_ << "\n";
            self->prepare_receive();
        });
}

void ServerSession::prepare_receive() {
    std::error_code fs_ec;
    fs::create_directories(save_dir_, fs_ec);
    if (fs_ec) { reject(AckStatus::SERVER_ERROR, "Cannot create save folder"); return; }

    // Refuse overwriting an existing file or colliding with a concurrent in-progress .part file
    fs::path final_path = save_dir_ / safe_name_;
    fs::path temp_path  = save_dir_ / (safe_name_ + ".part");
    if (fs::exists(final_path, fs_ec) || fs::exists(temp_path, fs_ec)) {
        reject(AckStatus::ALREADY_EXISTS, "File already exists or is already being received");
        return;
    }

    // Reserve the full declared size up front so concurrent sessions cannot exhaust the filesystem
    const auto space_info = fs::space(save_dir_, fs_ec);
    if (fs_ec) { reject(AckStatus::SERVER_ERROR, "Cannot check free disk space"); return; }
    auto reservation = disk_budget_->try_reserve(file_size_, space_info.available);
    if (!reservation) { reject(AckStatus::NO_SPACE, "Not enough disk space"); return; }
    reservation_ = std::move(*reservation);

    part_file_.open(temp_path, std::ios::binary);
    if (!part_file_.is_open()) { reject(AckStatus::SERVER_ERROR, "Cannot open temp file"); return; }

    final_path_ = final_path;
    temp_path_  = temp_path;

    if (!hash_ctx_ || EVP_DigestInit_ex(hash_ctx_.get(), EVP_sha256(), nullptr) != 1) {
        reject(AckStatus::SERVER_ERROR, "Hash init failed");
        return;
    }

    buffer_.resize(FileStreamer::CHUNK_SIZE);
    // Signal READY so the client begins streaming raw file payload bytes
    send_ack(AckStatus::READY, [self = shared_from_this()] { self->read_next_chunk(); });
}

//
// Chunk Reception & Streaming Verification
//

void ServerSession::read_next_chunk() {
    uint64_t remaining = file_size_ - bytes_received_;

    if (file_size_ > 0) {
        const int progress = static_cast<int>((bytes_received_ * 100) / file_size_);
        if (progress != last_pct_) {
            last_pct_ = progress;
            std::cout << "\r[SERVER] Progress: [" << std::string(progress / 2, '=')
                      << std::string(50 - progress / 2, ' ') << "] " << progress << "%" << std::flush;
            if (progress == 100) std::cout << std::endl;
            if (events_.on_progress) events_.on_progress(bytes_received_, file_size_);
        }
    }

    // Once all declared payload bytes have arrived, read the 47-byte END_OF_FILE sentinel
    if (remaining == 0) { read_eof_header(); return; }

    // Cap the read size to `remaining` so we never consume bytes belonging to the trailing EOF header
    std::size_t to_read = static_cast<std::size_t>(std::min<uint64_t>(remaining, buffer_.size()));
    net::async_read(*socket_, net::buffer(buffer_.data(), to_read),
        [self = shared_from_this()](const boost::system::error_code& ec, std::size_t n) {
            if (ec) {
                if (ec != net::error::operation_aborted)
                    std::cerr << "[SERVER ERROR] Connection lost mid-transfer: " << ec.message() << '\n';
                return;
            }
            self->reset_timeout();
            self->handle_chunk(n);
        });
}

void ServerSession::handle_chunk(std::size_t n) {
    part_file_.write(buffer_.data(), static_cast<std::streamsize>(n));
    if (!part_file_) { reject(AckStatus::SERVER_ERROR, "Disk write failed"); return; }
    if (EVP_DigestUpdate(hash_ctx_.get(), buffer_.data(), n) != 1) { reject(AckStatus::SERVER_ERROR, "Hash update failed"); return; }
    bytes_received_ += n;
    reservation_.written(n);
    read_next_chunk();
}

void ServerSession::read_eof_header() {
    net::async_read(*socket_, net::buffer(&eof_header_, sizeof(PacketHeader)),
        [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
            if (ec) {
                if (ec != net::error::operation_aborted)
                    std::cerr << "[SERVER ERROR] Failed to read EOF packet: " << ec.message() << '\n';
                return;
            }
            self->reset_timeout();
            self->finish_transfer();
        });
}

//
// Integrity Commit, ACKs & TLS Teardown
//

void ServerSession::finish_transfer() {
    if (eof_header_.msg_type != static_cast<uint8_t>(MessageType::END_OF_FILE)) {
        reject(AckStatus::BAD_REQUEST, "Expected END_OF_FILE packet");
        return;
    }

    // Flush and close before hashing/renaming so buffered write errors are caught
    part_file_.close();
    if (part_file_.fail()) {
        send_ack(AckStatus::SERVER_ERROR, [self = shared_from_this()] {
            self->shutdown_tls();
        });
        return;
    }

    std::array<uint8_t, 32> digest{};
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(hash_ctx_.get(), digest.data(), &digest_len) != 1) {
        send_ack(AckStatus::SERVER_ERROR, [self = shared_from_this()] {
            self->shutdown_tls();
        });
        return;
    }

    // Constant-time comparison against the sender's declared SHA-256 digest
    if (CRYPTO_memcmp(digest.data(), header_.file_hash, digest.size()) != 0) {
        std::cerr << "[SERVER] HASH MISMATCH. Discarding " << safe_name_ << '\n';
        send_ack(AckStatus::HASH_MISMATCH, [self = shared_from_this()] {
            self->shutdown_tls();
        });
        return;
    }

    // Atomically promote verified .part file to its final destination path
    std::error_code rename_ec;
    fs::rename(temp_path_, final_path_, rename_ec);
    if (rename_ec) {
        std::cerr << "[SERVER ERROR] Rename failed: " << rename_ec.message() << '\n';
        send_ack(AckStatus::SERVER_ERROR, [self = shared_from_this()] {
            self->shutdown_tls();
        });
        return;
    }

    finished_ = true;
    report_done(true, final_path_.string());
    std::cout << "[SERVER] Verified and saved: " << final_path_.string() << '\n';
    send_ack(AckStatus::OK, [self = shared_from_this()] {
        self->shutdown_tls();
    });
}

void ServerSession::reject(AckStatus status, const std::string& reason) {
    std::cerr << "[SERVER] Rejected peer: " << reason << '\n';
    send_ack(status, [self = shared_from_this()] {
        self->shutdown_tls();
    });
}

void ServerSession::shutdown_tls() {
    timer_.cancel();
    socket_->async_shutdown(
        [self = shared_from_this()](const boost::system::error_code& ec) {
            boost::system::error_code ignored_ec;
            self->socket_->lowest_layer().shutdown(net::ip::tcp::socket::shutdown_both, ignored_ec);
            self->socket_->lowest_layer().close(ignored_ec);

            // Treat peer-initiated EOF / stream_truncated / reset as normal post-ACK teardown
            if (ec && ec != net::error::eof &&
                ec != boost::asio::ssl::error::stream_truncated &&
                ec != net::error::operation_aborted &&
                ec != net::error::connection_reset) {
                std::cerr << "[SERVER ERROR] TLS shutdown failed: " << ec.message() << '\n';
            }
        });
}

void ServerSession::send_ack(AckStatus status, std::function<void()> on_sent) {
    std::memset(&ack_header_, 0, sizeof(PacketHeader));
    ack_header_.msg_type    = static_cast<uint8_t>(MessageType::ACK);
    ack_header_.payload_len = boost::endian::native_to_big(static_cast<uint32_t>(1));
    ack_status_             = static_cast<uint8_t>(status);

    // Scatter-gather write guarantees the 47-byte header and 1-byte status are queued atomically
    std::array<net::const_buffer, 2> bufs{
        net::buffer(&ack_header_, sizeof(PacketHeader)),
        net::buffer(&ack_status_, 1)
    };
    net::async_write(*socket_, bufs,
        [self = shared_from_this(), on_sent = std::move(on_sent)](const boost::system::error_code& ec, std::size_t) {
            if (ec) {
                if (ec != net::error::operation_aborted)
                    std::cerr << "[SERVER ERROR] Failed to send ACK: " << ec.message() << '\n';
                return;
            }
            self->reset_timeout();
            if (on_sent) on_sent();
        });
}

void ServerSession::report_done(bool ok, const std::string& msg) {
    if (reported_) return;
    reported_ = true;
    if (events_.on_finished) events_.on_finished(ok, msg);
}
