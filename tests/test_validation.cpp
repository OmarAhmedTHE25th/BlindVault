/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: tests/test_validation.cpp
    Purpose: Unit tests for metadata PacketHeader validation and cross-platform
             filename sanitization against traversal, reserved names, and control chars.
*/
#include <gtest/gtest.h>
#include <cstring>
#include <string>
#include <vector>
#include "validation.hpp"

namespace {

//! Build a big-endian PacketHeader matching the wire format sent by ClientNode.
// Builds a header the way the sender does: every number in big-endian
PacketHeader make_header(MessageType type, uint32_t payload_len, uint64_t file_size, uint16_t filename_len) {
    PacketHeader header{};
    header.msg_type        = static_cast<uint8_t>(type);
    header.payload_len     = boost::endian::native_to_big(payload_len);
    header.total_file_size = boost::endian::native_to_big(file_size);
    header.filename_len    = boost::endian::native_to_big(filename_len);
    return header;
}

//! Return a valid baseline METADATA PacketHeader for tests.
PacketHeader good_header() { return make_header(MessageType::METADATA, 9, 1234, 9); }

//! Convenience predicate returning true when sanitize_file_name accepts the given filename.
bool accepted(const std::string& name) {
    std::string clean;
    return validation::sanitize_file_name(name, clean);
}

} // namespace

//
// Metadata Header Validation
//

//! Verify that a well-formed METADATA header passes validation with AckStatus::READY.
TEST(HeaderCheck, NormalHeaderIsAccepted) {
    EXPECT_EQ(validation::check_metadata_header(good_header()), AckStatus::READY);
}

//! Verify that a METADATA header announcing a zero-byte file is accepted.
TEST(HeaderCheck, EmptyFileIsAccepted) {
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 5, 0, 5)), AckStatus::READY);
}

//! Verify that non-METADATA or unknown message types are rejected as BAD_REQUEST.
TEST(HeaderCheck, WrongMessageTypeIsRefused) {
    for (MessageType type : {MessageType::CHUNK, MessageType::END_OF_FILE, MessageType::ACK}) {
        EXPECT_EQ(validation::check_metadata_header(make_header(type, 9, 1234, 9)), AckStatus::BAD_REQUEST);
    }
    PacketHeader header = good_header();
    header.msg_type = 0xFF;
    EXPECT_EQ(validation::check_metadata_header(header), AckStatus::BAD_REQUEST);
}

//! Verify that a METADATA header with a zero-length filename is rejected as BAD_REQUEST.
TEST(HeaderCheck, ZeroLengthFilenameIsRefused) {
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 0, 10, 0)), AckStatus::BAD_REQUEST);
}

//! Verify that filename_len is accepted at MAX_FILENAME_LEN and rejected at MAX_FILENAME_LEN + 1.
TEST(HeaderCheck, FilenameLengthLimitIsExact) {
    const uint16_t max = validation::MAX_FILENAME_LEN;
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, max, 10, max)), AckStatus::READY);
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, max + 1, 10, max + 1)), AckStatus::BAD_REQUEST);
}

//! Verify that payload_len must equal filename_len in METADATA headers.
TEST(HeaderCheck, PayloadLengthMustMatchFilenameLength) {
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 100, 10, 9)), AckStatus::BAD_REQUEST);
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 9, 10, 100)), AckStatus::BAD_REQUEST);
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 0xFFFFFFFF, 10, 9)), AckStatus::BAD_REQUEST);
}

//! Verify that total_file_size is accepted up to the configured limit and rejected above it.
TEST(HeaderCheck, FileSizeLimitIsExact) {
    EXPECT_EQ(validation::check_metadata_header(good_header(), 1000), AckStatus::FILE_TOO_LARGE);   // 1234 > 1000
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 9, 1000, 9), 1000), AckStatus::READY);
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 9, 1001, 9), 1000), AckStatus::FILE_TOO_LARGE);
}

//! Verify that an extreme UINT64_MAX file size claim is rejected as FILE_TOO_LARGE.
TEST(HeaderCheck, AbsurdFileSizeClaimIsRefused) {
    EXPECT_EQ(validation::check_metadata_header(make_header(MessageType::METADATA, 9, UINT64_MAX, 9)), AckStatus::FILE_TOO_LARGE);
}

//
// Cross-Platform Filename Sanitization
//

//! Verify that standard safe filenames with spaces, hyphens, and extensions are accepted.
TEST(Sanitize, OrdinaryNamesAreAccepted) {
    for (const char* name : {"photo.jpg", "my file.txt", "report-v2_final.pdf", "archive.tar.gz",
                             "noextension", "CONSOLE.txt", "COM10.txt", "a"}) {
        EXPECT_TRUE(accepted(name)) << name;
    }
}

//! Verify that valid UTF-8 non-ASCII filenames are accepted.
TEST(Sanitize, NonAsciiNamesAreAccepted) {
    EXPECT_TRUE(accepted("\xD9\x85\xD9\x84\xD9\x81.txt"));   // Arabic "ملف.txt" as UTF-8 bytes
}

//! Verify that sanitize_file_name returns an accepted filename verbatim.
TEST(Sanitize, AcceptedNameIsReturnedUnchanged) {
    std::string clean;
    ASSERT_TRUE(validation::sanitize_file_name("my file.txt", clean));
    EXPECT_EQ(clean, "my file.txt");
}

//! Verify that empty names, dot references, and leading-dot hidden names are rejected.
TEST(Sanitize, EmptyAndDotNamesAreRefused) {
    for (const char* name : {"", ".", "..", "...", ".hidden"}) {
        EXPECT_FALSE(accepted(name)) << "[" << name << "]";
    }
}

//! Verify that POSIX and Windows path separators and traversal sequences are rejected.
TEST(Sanitize, PathTraversalIsRefusedOnEveryOS) {
    for (const char* name : {"../secret.txt", "..\\secret.txt", "/etc/passwd", "C:\\Windows\\x.dll",
                             "dir/file.txt", "dir\\file.txt", "./file.txt", "a/../b"}) {
        EXPECT_FALSE(accepted(name)) << name;
    }
}

//! Verify that NTFS alternate data stream syntax using colons is rejected.
TEST(Sanitize, NtfsHiddenStreamsAreRefused) {
    EXPECT_FALSE(accepted("file.txt:secret"));
    EXPECT_FALSE(accepted("file.txt:secret:$DATA"));
}

//! Verify that Windows reserved device names are rejected case-insensitively with or without extensions.
TEST(Sanitize, WindowsReservedNamesAreRefusedInAnyCase) {
    for (const char* name : {"CON", "con", "Con.txt", "NUL.tar.gz", "prn", "AUX.log", "COM1", "com9.txt",
                             "LPT1", "lpt9.txt", "CON .txt"}) {
        EXPECT_FALSE(accepted(name)) << name;
    }
}

//! Verify that embedded NUL bytes, whitespace control chars, ESC sequences, and DEL are rejected.
TEST(Sanitize, ControlCharactersAreRefused) {
    EXPECT_FALSE(accepted(std::string("a\0b", 3)));    // embedded NUL
    EXPECT_FALSE(accepted("a\tb"));
    EXPECT_FALSE(accepted("a\nb"));
    EXPECT_FALSE(accepted("a\x1b[31mb"));              // terminal escape sequence
    EXPECT_FALSE(accepted("a\x7f""b"));                // DEL
}

//! Verify that characters forbidden by Windows filesystems are rejected on all platforms.
TEST(Sanitize, CharactersWindowsForbidsAreRefused) {
    for (const char* name : {"a<b", "a>b", "a\"b", "a|b", "a?b", "a*b"}) {
        EXPECT_FALSE(accepted(name)) << name;
    }
}

//! Verify that filenames ending in a trailing dot or space are rejected.
TEST(Sanitize, TrailingDotOrSpaceIsRefused) {
    EXPECT_FALSE(accepted("file."));
    EXPECT_FALSE(accepted("file.txt."));
    EXPECT_FALSE(accepted("file.txt "));
}

//! Verify that filename sanitization enforces MAX_FILENAME_LEN as an exact upper bound.
TEST(Sanitize, LengthLimitIsExact) {
    EXPECT_TRUE(accepted(std::string(validation::MAX_FILENAME_LEN, 'a')));
    EXPECT_FALSE(accepted(std::string(validation::MAX_FILENAME_LEN + 1, 'a')));
}

//! Verify that a rejected filename leaves the caller's output string unmodified.
TEST(Sanitize, RefusedNameLeavesOutputUntouched) {
    std::string clean = "previous";
    EXPECT_FALSE(validation::sanitize_file_name("../x", clean));
    EXPECT_EQ(clean, "previous");
}
