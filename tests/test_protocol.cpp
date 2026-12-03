/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: tests/test_protocol.cpp
    Purpose: Unit tests verifying PacketHeader wire layout invariants and
             AckStatus human-readable status descriptions.
*/
#include <gtest/gtest.h>
#include <cstddef>
#include "protocol.hpp"

//
// Wire Header Layout
//

//! Verify that the packed PacketHeader wire structure is exactly 47 bytes with no padding.
TEST(Protocol, HeaderIsExactly47Bytes) {
    EXPECT_EQ(sizeof(PacketHeader), 47u);
}

//! Verify that every PacketHeader field sits at its documented wire-protocol byte offset.
TEST(Protocol, FieldsSitAtTheDocumentedOffsets) {
    EXPECT_EQ(offsetof(PacketHeader, msg_type), 0u);
    EXPECT_EQ(offsetof(PacketHeader, payload_len), 1u);
    EXPECT_EQ(offsetof(PacketHeader, total_file_size), 5u);
    EXPECT_EQ(offsetof(PacketHeader, filename_len), 13u);
    EXPECT_EQ(offsetof(PacketHeader, file_hash), 15u);
}

//
// ACK Status Descriptions
//

//! Verify that every defined AckStatus enum value maps to a non-default description string.
TEST(Protocol, EveryAckStatusHasADescription) {
    const AckStatus all[] = {
        AckStatus::OK, AckStatus::HASH_MISMATCH, AckStatus::SERVER_ERROR,
        AckStatus::READY, AckStatus::BAD_REQUEST, AckStatus::FILE_TOO_LARGE,
        AckStatus::UNSAFE_FILENAME, AckStatus::ALREADY_EXISTS, AckStatus::NO_SPACE
    };
    for (AckStatus status : all) {
        EXPECT_STRNE(describe(status), "unknown reason")
            << "status " << static_cast<int>(status) << " has no description";
    }
}

//! Verify that an unrecognized AckStatus wire code safely falls back to "unknown reason".
TEST(Protocol, UnknownStatusFromTheNetworkIsHandledSafely) {
    EXPECT_STREQ(describe(static_cast<AckStatus>(200)), "unknown reason");
}
