/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/security/disk_budget.hpp
    Purpose: Thread-safe disk space reservation accounting to prevent concurrent uploads from exhausting storage.
*/

#pragma once

#include <algorithm>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>

//! Minimum disk headroom (bytes) that must remain free after all active reservations.
//! Can be overridden at build time with `-DP2P_MIN_FREE_BYTES=<bytes>` (e.g. for unit tests).
#ifndef P2P_MIN_FREE_BYTES
#define P2P_MIN_FREE_BYTES (100ULL * 1024 * 1024)   //!< Default 100 MiB safety floor.
#endif

/*!
 * @brief Coordinates disk-space reservations across concurrent uploads.
 *
 * Prevents TOCTOU disk exhaustion where multiple uploads each observe sufficient free space
 * independently and collectively fill the filesystem. Each upload reserves its declared size
 * up front and decrements the reservation as bytes are flushed to disk.
 *
 * @note Must be managed by `std::shared_ptr` (e.g., via `std::make_shared`) because every
 *       `Reservation` holds a `shared_ptr` back-reference via `shared_from_this()`.
 * @note Performs no socket or filesystem I/O so it can be deterministically unit-tested.
 */
class DiskBudget : public std::enable_shared_from_this<DiskBudget> {
public:
    static constexpr uint64_t DEFAULT_MIN_FREE_BYTES = P2P_MIN_FREE_BYTES; //!< Compile-time default free-space floor.

    /*!
     * @brief RAII lease representing bytes promised to a single in-flight upload.
     *
     * Automatically returns any unconsumed bytes to its parent `DiskBudget` upon destruction
     * or move-assignment, ensuring failed or aborted uploads never leak quota.
     */
    class Reservation {
    public:
        Reservation() = default;                       //!< Construct an empty reservation promising 0 bytes.
        Reservation(const Reservation&) = delete;
        Reservation& operator=(const Reservation&) = delete;

        //! Transfer ownership of the remaining reserved bytes from `other`.
        Reservation(Reservation&& other) noexcept
            : budget_(std::move(other.budget_)), remaining_(other.remaining_) { other.remaining_ = 0; }

        //! Release any currently held reservation and take ownership from `other`.
        Reservation& operator=(Reservation&& other) noexcept {
            if (this != &other) {
                release();
                budget_ = std::move(other.budget_);
                remaining_ = other.remaining_;
                other.remaining_ = 0;
            }
            return *this;
        }

        //! Release any unconsumed reserved bytes back to the parent `DiskBudget`.
        ~Reservation() { release(); }

        /*!
         * @brief Record that `bytes` have been physically written to disk.
         * @param bytes Number of bytes flushed to storage (clamped to `remaining_`).
         * @note Decrements the budget's promised total so written bytes are not double-counted
         *       against the OS's updated free-space reading.
         */
        void written(uint64_t bytes) {
            if (!budget_) return;
            const uint64_t done = std::min(bytes, remaining_);
            remaining_ -= done;
            budget_->give_back(done);
        }

        //! Return the number of reserved bytes not yet written to disk.
        uint64_t remaining() const { return remaining_; }

    private:
        friend class DiskBudget;

        //! Construct an active reservation bound to `budget` for `bytes`.
        Reservation(std::shared_ptr<DiskBudget> budget, uint64_t bytes)
            : budget_(std::move(budget)), remaining_(bytes) {}

        //! Return all remaining bytes to `budget_` and reset this reservation to empty.
        void release() {
            if (budget_) budget_->give_back(remaining_);
            budget_.reset();
            remaining_ = 0;
        }

        std::shared_ptr<DiskBudget> budget_; //!< Parent budget to refund on write or destruction.
        uint64_t remaining_ = 0;             //!< Unwritten bytes still promised by this lease.
    };

    //! Construct a `DiskBudget` enforcing at least `min_free_bytes` of unallocated headroom.
    explicit DiskBudget(uint64_t min_free_bytes = DEFAULT_MIN_FREE_BYTES)
        : min_free_bytes_(min_free_bytes) {}

    /*!
     * @brief Attempt to reserve `bytes` given the filesystem's currently reported free space.
     * @param bytes Number of bytes required by the incoming upload.
     * @param available_now Current free space reported by the target filesystem.
     * @return An active `Reservation` on success, or `std::nullopt` if reserving `bytes` would
     *         breach `min_free_bytes_` after accounting for all other active reservations.
     * @note Subtraction is ordered defensively to avoid unsigned integer underflow/wraparound.
     */
    std::optional<Reservation> try_reserve(uint64_t bytes, uint64_t available_now) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (bytes > 0) {   // An empty file requires no disk space
            // Check step-by-step without addition to prevent uint64_t overflow
            if (bytes > available_now) return std::nullopt;
            const uint64_t after_this = available_now - bytes;
            if (promised_ > after_this) return std::nullopt;
            if (after_this - promised_ < min_free_bytes_) return std::nullopt;
        }
        promised_ += bytes;
        return Reservation(shared_from_this(), bytes);
    }

    //! Return the total number of bytes currently promised across all active uploads.
    uint64_t promised() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return promised_;
    }

private:
    //! Refund up to `bytes` from the total promised counter (clamped to prevent underflow).
    void give_back(uint64_t bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        promised_ -= std::min(bytes, promised_);
    }

    mutable std::mutex mutex_;      //!< Guards concurrent access to `promised_`.
    uint64_t promised_ = 0;         //!< Aggregate bytes reserved by in-flight uploads.
    const uint64_t min_free_bytes_; //!< Minimum free bytes that must remain unallocated.
};
