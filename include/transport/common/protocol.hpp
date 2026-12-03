/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/common/protocol.hpp
    Purpose: Binary wire protocol definitions (message types, ACK status codes, and 47-byte PacketHeader).
*/

#pragma once

#include <cstdint>
#include <type_traits>

//! Wire-level packet discriminator identifying the frame role in the file transfer state machine.
enum class MessageType : uint8_t {
    METADATA    = 0x01,  //!< File name length, total size, and full-file SHA-256 digest (followed by filename bytes).
    CHUNK       = 0x02,  //!< Reserved discriminator for framed binary file chunks.
    END_OF_FILE = 0x03,  //!< Sentinel header signaling all file payload bytes have been transmitted.
    ACK         = 0x04   //!< Receiver confirmation frame carrying a 1-byte `AckStatus` payload.
};

//! Result codes returned by the receiver inside the 1-byte payload of an `MessageType::ACK` frame.
enum class AckStatus : uint8_t {
    OK              = 0,  //!< Final verdict: SHA-256 verified and file atomically committed to disk.
    HASH_MISMATCH   = 1,  //!< Computed SHA-256 did not match `PacketHeader::file_hash`; temp file discarded.
    SERVER_ERROR    = 2,  //!< Internal receiver-side I/O, hashing, or filesystem error.
    READY           = 3,  //!< Green light after METADATA validation; sender may begin streaming file bytes.
    BAD_REQUEST     = 4,  //!< Malformed packet type, unexpected framing, or invalid header fields.
    FILE_TOO_LARGE  = 5,  //!< Declared `total_file_size` exceeds the receiver's configured limit.
    UNSAFE_FILENAME = 6,  //!< Filename failed path-traversal or character sanitization checks.
    ALREADY_EXISTS  = 7,  //!< Target file or in-progress `.part` file already exists on the receiver.
    NO_SPACE        = 8   //!< Receiver lacks sufficient free disk budget to reserve `total_file_size`.
};

/*!
 * @brief Converts an `AckStatus` code into a human-readable diagnostic string.
 * @param status Receiver acknowledgment status code.
 * @return Null-terminated static description string.
 */
inline const char* describe(AckStatus status) {
    switch (status) {
        case AckStatus::OK:              return "file verified and saved";
        case AckStatus::HASH_MISMATCH:   return "hash did not match, file discarded";
        case AckStatus::SERVER_ERROR:    return "receiver-side error";
        case AckStatus::READY:           return "ready to receive";
        case AckStatus::BAD_REQUEST:     return "malformed request";
        case AckStatus::FILE_TOO_LARGE:  return "file is larger than the receiver allows";
        case AckStatus::UNSAFE_FILENAME: return "filename not allowed";
        case AckStatus::ALREADY_EXISTS:  return "a file with that name already exists";
        case AckStatus::NO_SPACE:        return "not enough disk space on the receiver";
    }
    return "unknown reason";
}

#pragma pack(push, 1)
/*!
 * @brief Packed 47-byte fixed wire header preceding control and metadata frames over mTLS.
 * @note All multi-byte integer fields (`payload_len`, `total_file_size`, `filename_len`) are
 *       encoded in big-endian (network byte order) on the wire.
 */
struct PacketHeader {
    uint8_t  msg_type;         //!< 1 byte: `MessageType` discriminator.
    uint32_t payload_len;      //!< 4 bytes (big-endian): Byte length of the payload immediately following this header.
    uint64_t total_file_size;  //!< 8 bytes (big-endian): Total byte length of the file being transferred.
    uint16_t filename_len;     //!< 2 bytes (big-endian): Byte length of the UTF-8 filename payload.
    uint8_t  file_hash[32];    //!< 32 bytes: Raw 256-bit SHA-256 digest of the complete file.
};
#pragma pack(pop)

// Enforce layout size at compile-time to guarantee cross-platform alignment
static_assert(sizeof(PacketHeader) == 47, "PacketHeader must be exactly 47 bytes!");