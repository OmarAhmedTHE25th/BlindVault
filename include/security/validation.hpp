/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/security/validation.hpp
    Purpose: Pure, side-effect-free protocol header validation and cross-platform filename sanitization.
*/

#pragma once

#include <array>
#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>
#include <boost/endian/conversion.hpp>
#include "protocol.hpp"

namespace validation {

//! Maximum accepted filename length (200 instead of 255 so `<name>.part` stays within 255-byte filesystem limits).
inline constexpr uint16_t MAX_FILENAME_LEN = 200;

//! Default maximum allowed upload size (10 GiB).
inline constexpr uint64_t MAX_FILE_SIZE    = 10ULL * 1024 * 1024 * 1024;   //!< 10 GiB upload ceiling.

/*!
 * @brief Validate a wire-format (big-endian) `METADATA` packet header before allocating resources.
 * @param header Raw `PacketHeader` received from the network in big-endian byte order.
 * @param max_file_size Maximum permitted file size in bytes (defaults to `MAX_FILE_SIZE`).
 * @return `AckStatus::READY` if valid, `AckStatus::BAD_REQUEST` for structural/type mismatches,
 *         or `AckStatus::FILE_TOO_LARGE` if the declared file size exceeds `max_file_size`.
 */
inline AckStatus check_metadata_header(const PacketHeader& header,
                                       uint64_t max_file_size = MAX_FILE_SIZE) {
    if (header.msg_type != static_cast<uint8_t>(MessageType::METADATA)) {
        return AckStatus::BAD_REQUEST;
    }
    // Convert network-order (big-endian) header fields to host byte order before bounds checks
    const uint32_t payload_len  = boost::endian::big_to_native(header.payload_len);
    const uint16_t filename_len = boost::endian::big_to_native(header.filename_len);
    const uint64_t file_size    = boost::endian::big_to_native(header.total_file_size);

    // Payload of a METADATA frame must consist solely of the filename bytes
    if (filename_len == 0 || filename_len > MAX_FILENAME_LEN || payload_len != filename_len) {
        return AckStatus::BAD_REQUEST;
    }
    if (file_size > max_file_size) {
        return AckStatus::FILE_TOO_LARGE;
    }
    return AckStatus::READY;
}

/*!
 * @brief Validate that a peer-supplied filename is a plain, safe, cross-platform basename.
 * @param raw Untrusted filename string received in a `METADATA` packet.
 * @param clean_name Output parameter set to `raw` only when validation succeeds.
 * @return `true` if `raw` passes all security checks, `false` otherwise.
 * @note Enforces identical rules on Linux and Windows (rejecting path traversal, control chars,
 *       NTFS ADS colons, hidden dotfiles, trailing dots/spaces, and Windows DOS device names).
 */
inline bool sanitize_file_name(const std::string& raw, std::string& clean_name) {
    if (raw.empty() || raw.size() > MAX_FILENAME_LEN) return false;

    // Reject control characters (including NUL) and Windows-forbidden characters, which also
    // eliminates all path separators ('/', '\\') and ':' used by NTFS alternate data streams.
    constexpr std::string_view forbidden = "<>:\"/\\|?*";
    for (unsigned char c : raw) {
        if (c < 0x20 || c == 0x7F) return false;
        if (forbidden.find(static_cast<char>(c)) != std::string_view::npos) return false;
    }

    // Reject hidden dotfiles (including "." and "..") and trailing dots/spaces, which Windows
    // silently strips at open time and would cause the on-disk name to differ from the validated name.
    if (raw.front() == '.' || raw.back() == '.' || raw.back() == ' ') return false;

    // Reject Windows reserved DOS device names with or without extensions (e.g., "con", "NUL.txt", "COM1 .dat")
    std::string stem = raw.substr(0, raw.find('.'));
    while (!stem.empty() && stem.back() == ' ') stem.pop_back();
    for (char& c : stem) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    static constexpr std::array<std::string_view, 22> reserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };
    for (std::string_view name : reserved) {
        if (stem == name) return false;
    }

    clean_name = raw;
    return true;
}

} // namespace validation
