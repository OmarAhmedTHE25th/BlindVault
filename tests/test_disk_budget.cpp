/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: tests/test_disk_budget.cpp
    Purpose: Unit tests for DiskBudget reservation accounting, concurrency
             headroom, overflow protection, and RAII lifetime semantics.
*/
#include <gtest/gtest.h>
#include <cstdint>
#include <memory>
#include <utility>
#include "disk_budget.hpp"

namespace {
constexpr uint64_t MB = 1000 * 1000;

//! Create a DiskBudget configured with an optional minimum free-space reserve.
std::shared_ptr<DiskBudget> make_budget(uint64_t min_free = 0) {
    return std::make_shared<DiskBudget>(min_free);
}
}

//
// Basic Capacity & Reservation Accounting
//

//! Verify that a single upload smaller than available free space is accepted.
TEST(DiskBudget, SingleUploadThatFitsIsAccepted) {
    auto budget = make_budget();
    EXPECT_TRUE(budget->try_reserve(800 * MB, 1000 * MB).has_value());
}

//! Verify that an upload exceeding free space is refused without altering promised bytes.
TEST(DiskBudget, SingleUploadBiggerThanTheFreeSpaceIsRefused) {
    auto budget = make_budget();
    EXPECT_FALSE(budget->try_reserve(1001 * MB, 1000 * MB).has_value());
    EXPECT_EQ(budget->promised(), 0u);
}

//! Verify that an upload equal to the exact available free space is accepted.
TEST(DiskBudget, UploadExactlyTheSizeOfTheFreeSpaceIsAccepted) {
    auto budget = make_budget();
    EXPECT_TRUE(budget->try_reserve(1000 * MB, 1000 * MB).has_value());
}

//! Verify that concurrent uploads fitting individually but exceeding total capacity cannot both be reserved.
// The bug this class exists to fix: each upload alone fits, both together do not
TEST(DiskBudget, TwoUploadsThatFitSeparatelyButNotTogetherAreNotBothAccepted) {
    auto budget = make_budget();
    auto first = budget->try_reserve(600 * MB, 1000 * MB);
    ASSERT_TRUE(first.has_value());
    EXPECT_FALSE(budget->try_reserve(600 * MB, 1000 * MB).has_value());
    EXPECT_TRUE(budget->try_reserve(400 * MB, 1000 * MB).has_value());   // but this one still fits
}

//! Verify that destroying a Reservation releases its promised bytes back to the budget.
TEST(DiskBudget, FinishingAnUploadFreesItsPromise) {
    auto budget = make_budget();
    {
        auto first = budget->try_reserve(600 * MB, 1000 * MB);
        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(budget->promised(), 600 * MB);
    }   // first goes out of scope here: the upload ended
    EXPECT_EQ(budget->promised(), 0u);
    EXPECT_TRUE(budget->try_reserve(600 * MB, 1000 * MB).has_value());
}

//
// Write Progress & Minimum Free-Space Reserve
//

//! Verify that bytes reported as written are deducted from both remaining and total promised counts.
TEST(DiskBudget, BytesAlreadyWrittenStopCountingAsPromised) {
    auto budget = make_budget();
    auto first = budget->try_reserve(600 * MB, 1000 * MB);
    ASSERT_TRUE(first.has_value());
    first->written(500 * MB);                       // the disk now really has 500 MB less free
    EXPECT_EQ(budget->promised(), 100 * MB);
    EXPECT_EQ(first->remaining(), 100 * MB);
    // real free space is now 500 MB; 100 MB are still promised, so 400 MB are left to hand out
    EXPECT_TRUE(budget->try_reserve(400 * MB, 500 * MB).has_value());
}

//! Verify that reporting more written bytes than reserved clamps remaining and promised to zero.
TEST(DiskBudget, WritingMoreThanPromisedNeverGoesNegative) {
    auto budget = make_budget();
    auto reservation = budget->try_reserve(100 * MB, 1000 * MB);
    ASSERT_TRUE(reservation.has_value());
    reservation->written(5000 * MB);
    EXPECT_EQ(reservation->remaining(), 0u);
    EXPECT_EQ(budget->promised(), 0u);
}

//! Verify that try_reserve always preserves the configured minimum free-space headroom.
TEST(DiskBudget, MinimumFreeSpaceIsAlwaysLeftOver) {
    auto budget = make_budget(100 * MB);
    EXPECT_FALSE(budget->try_reserve(950 * MB, 1000 * MB).has_value());   // would leave only 50 MB
    EXPECT_TRUE(budget->try_reserve(900 * MB, 1000 * MB).has_value());    // leaves exactly 100 MB
}

//! Verify that minimum free-space checks account for bytes already promised to other active uploads.
TEST(DiskBudget, MinimumFreeSpaceCountsPromisesOfOtherUploadsToo) {
    auto budget = make_budget(100 * MB);
    auto first = budget->try_reserve(500 * MB, 1000 * MB);
    ASSERT_TRUE(first.has_value());
    EXPECT_FALSE(budget->try_reserve(401 * MB, 1000 * MB).has_value());
    EXPECT_TRUE(budget->try_reserve(400 * MB, 1000 * MB).has_value());
}

//
// Edge Cases, Overflow Protection & RAII Semantics
//

//! Verify that a zero-byte upload is accepted even when free space is zero.
TEST(DiskBudget, EmptyFileIsAlwaysAccepted) {
    auto budget = make_budget(100 * MB);
    EXPECT_TRUE(budget->try_reserve(0, 0).has_value());
}

//! Verify that UINT64_MAX-scale sizes are rejected cleanly without unsigned integer overflow.
TEST(DiskBudget, AbsurdSizesAreRefusedWithoutOverflow) {
    auto budget = make_budget(100 * MB);
    EXPECT_FALSE(budget->try_reserve(UINT64_MAX, 1000 * MB).has_value());
    EXPECT_FALSE(budget->try_reserve(UINT64_MAX, UINT64_MAX).has_value());
    auto first = budget->try_reserve(500 * MB, 1000 * MB);
    ASSERT_TRUE(first.has_value());
    EXPECT_FALSE(budget->try_reserve(UINT64_MAX - 10, UINT64_MAX).has_value());
    EXPECT_EQ(budget->promised(), 500 * MB);
}

//! Verify that move-constructing and move-assigning a Reservation releases its bytes exactly once.
TEST(DiskBudget, MovingAReservationDoesNotGiveItBackTwice) {
    auto budget = make_budget();
    auto first = budget->try_reserve(300 * MB, 1000 * MB);
    ASSERT_TRUE(first.has_value());
    DiskBudget::Reservation kept = std::move(*first);
    first.reset();
    EXPECT_EQ(budget->promised(), 300 * MB);   // still held by `kept`
    DiskBudget::Reservation other;
    other = std::move(kept);
    EXPECT_EQ(budget->promised(), 300 * MB);
    other = DiskBudget::Reservation();         // replaced by an empty one: released exactly once
    EXPECT_EQ(budget->promised(), 0u);
}

//! Verify that an outstanding Reservation keeps its parent DiskBudget alive via shared ownership.
TEST(DiskBudget, ReservationKeepsTheBudgetAliveAfterTheOwnerIsGone) {
    DiskBudget::Reservation reservation;
    {
        auto budget = make_budget();
        auto result = budget->try_reserve(10 * MB, 100 * MB);
        ASSERT_TRUE(result.has_value());
        reservation = std::move(*result);
    }   // the budget's last outside owner is gone, the reservation must not dangle
    reservation.written(5 * MB);
    EXPECT_EQ(reservation.remaining(), 5 * MB);
}
