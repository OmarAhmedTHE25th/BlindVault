/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/erasure_shard_backend.hpp
    Purpose: Pluggable 2-of-3 erasure shard storage backend interface and local
             filesystem implementation.
*/

#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

namespace vault_gateway {

// ----------------------------------------------------------------------------
// Abstract Erasure Shard Storage Interface
// ----------------------------------------------------------------------------

/*!
    @brief Pluggable storage backend for 2-of-3 XOR erasure-coded ciphertext shards.
    @note Implementations persist and retrieve shards indexed `0..2` for each offloaded blob.
*/
class ErasureShardBackend {
public:
    virtual ~ErasureShardBackend() = default;

    /*!
        @brief Persists a single erasure shard for `blob_name`.
        @param blob_name   Logical encrypted blob filename.
        @param shard_index Zero-based shard index (`0`, `1`, or `2`).
        @param shard       Raw shard payload bytes.
    */
    virtual void write_shard(const std::filesystem::path& blob_name,
                             std::size_t shard_index,
                             const std::vector<uint8_t>& shard) = 0;

    /*!
        @brief Retrieves a single erasure shard for `blob_name`, if available.
        @param blob_name   Logical encrypted blob filename.
        @param shard_index Zero-based shard index (`0`, `1`, or `2`).
        @return Shard bytes if present and readable, or `std::nullopt` if missing/unreachable.
    */
    virtual std::optional<std::vector<uint8_t>> read_shard(
        const std::filesystem::path& blob_name,
        std::size_t shard_index) = 0;
};

// ----------------------------------------------------------------------------
// Local Filesystem Shard Backend
// ----------------------------------------------------------------------------

//! Local filesystem implementation storing 2-of-3 erasure shards under a single directory
class LocalErasureShardBackend final : public ErasureShardBackend {
public:
    //! Constructs a local shard backend rooted at `shard_dir`
    explicit LocalErasureShardBackend(std::filesystem::path shard_dir);

    //! Writes shard `shard_index` for `blob_name` to disk under `shard_dir_`
    void write_shard(const std::filesystem::path& blob_name,
                     std::size_t shard_index,
                     const std::vector<uint8_t>& shard) override;

    //! Reads shard `shard_index` for `blob_name` from `shard_dir_`, or returns `std::nullopt`
    std::optional<std::vector<uint8_t>> read_shard(
        const std::filesystem::path& blob_name,
        std::size_t shard_index) override;

private:
    std::filesystem::path shard_dir_; //!< Root directory storing `<blob>.shard<N>` files
};

} // namespace vault_gateway
