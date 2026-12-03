/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/common/events.hpp
    Purpose: Optional observer callbacks bridging transport-layer transfer events to CLI/UI consumers.
*/

#pragma once

#include <cstdint>
#include <functional>
#include <string>

/*!
 * @brief Bundle of optional callbacks invoked by ClientNode and ServerSession to report transfer lifecycle events.
 * @note Every callback is optional; leaving a `std::function` empty disables that notification
 *       without affecting CLI or automated test execution.
 */
struct TransferEvents {
    std::function<void(const std::string& line)> on_log;                         //!< Human-readable status line already prefixed with `[CLIENT]` or `[SERVER]`.
    std::function<void(uint64_t done, uint64_t total)> on_progress;              //!< Bytes transferred so far and total expected size (`total` may be 0 for empty files).
    std::function<void(bool success, const std::string& message)> on_finished;   //!< Fired exactly once per transfer regardless of success or failure.
    std::function<void(const std::string& name, const std::string& fingerprint)> on_peer; //!< Invoked after mTLS verification with the peer's friendly name (if known) and SHA-256 fingerprint.
};