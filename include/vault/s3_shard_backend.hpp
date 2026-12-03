/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/s3_shard_backend.hpp
    Purpose: Multi-bucket S3-compatible 2-of-3 erasure shard backend with
             AWS Signature Version 4 (SigV4) signing over HTTP/HTTPS via Boost.Beast.
*/

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "erasure_shard_backend.hpp"

namespace vault_gateway {

// ----------------------------------------------------------------------------
// S3 Endpoint Configuration & AWS SigV4 Types
// ----------------------------------------------------------------------------

//! Connection, bucket, credential, and TLS settings for a single S3-compatible shard endpoint
struct S3BucketConfig {
    bool use_tls = true;             //!< True for HTTPS, false for plaintext HTTP
    std::string host;                //!< Endpoint hostname or IP address
    std::string port = "443";        //!< TCP port string (default `"443"` for HTTPS)
    std::string bucket;              //!< Target S3 bucket name
    std::string key_prefix;          //!< Optional object key prefix inside bucket (no leading/trailing `/`)
    std::string region = "us-east-1"; //!< AWS signing region
    std::string access_key;          //!< S3 access key ID
    std::string secret_key;          //!< S3 secret access key
    std::string ca_file;             //!< Optional custom CA bundle path for private/self-signed endpoints
    std::size_t timeout_ms = 5000;   //!< Network connect/read/write timeout in milliseconds
};

//! Pre-computed HTTP headers produced by `sign_aws_v4()` for an S3 request
struct AwsSigV4SignedHeaders {
    std::string host_header;         //!< Canonical `Host` header value
    std::string amz_date;            //!< `x-amz-date` timestamp (`YYYYMMDDTHHMMSSZ`)
    std::string content_sha256_hex;  //!< Lowercase hex SHA-256 of the request body (`x-amz-content-sha256`)
    std::string authorization;       //!< Full `AWS4-HMAC-SHA256` `Authorization` header value
    std::string canonical_uri;       //!< URI-encoded canonical request path
};

// ----------------------------------------------------------------------------
// Endpoint Parsing & AWS SigV4 Signing Helpers
// ----------------------------------------------------------------------------

/*!
    @brief Parses an S3 endpoint URL into an `S3BucketConfig`.
    @param url Endpoint URL such as `"http://127.0.0.1:9000/blindvault-shard0"` or
               `"https://s3.us-east-1.amazonaws.com/my-bucket/optional-prefix"`.
    @return Populated `S3BucketConfig` (host, port, `use_tls`, bucket, `key_prefix`,
            and optional embedded userinfo credentials).
    @throws std::invalid_argument If the URL scheme, host, or bucket segment is malformed.
*/
S3BucketConfig parse_s3_endpoint_url(std::string_view url);

/*!
    @brief Computes AWS Signature Version 4 (`AWS4-HMAC-SHA256`) headers for S3 PUT/GET/HEAD requests.
    @param method            HTTP method (`"PUT"`, `"GET"`, or `"HEAD"`).
    @param config            Target bucket configuration and credentials.
    @param object_key        Object key relative to the bucket (or `key_prefix`).
    @param body              Raw request body bytes (empty for GET/HEAD).
    @param override_amz_date Optional fixed `YYYYMMDDTHHMMSSZ` timestamp for deterministic tests.
    @return Signed headers ready to attach to the outbound HTTP request.
*/
AwsSigV4SignedHeaders sign_aws_v4(std::string_view method,
                                   const S3BucketConfig& config,
                                   std::string_view object_key,
                                   const std::vector<uint8_t>& body,
                                   std::string_view override_amz_date = {});

// ----------------------------------------------------------------------------
// Multi-Bucket S3 Erasure Shard Backend
// ----------------------------------------------------------------------------

/*!
    @brief 2-of-3 erasure shard backend distributing shards across 3 independent S3-compatible buckets.
    @note Supports AWS S3, MinIO, Backblaze B2, and Cloudflare R2 over HTTP or HTTPS via Boost.Beast.
*/
class S3MultiBucketShardBackend final : public ErasureShardBackend {
public:
    //! Constructs a backend backed by 3 independent bucket configurations (indices `0..2`)
    explicit S3MultiBucketShardBackend(std::array<S3BucketConfig, 3> buckets);

    //! Uploads shard `shard_index` to its corresponding S3 bucket via signed HTTP PUT
    void write_shard(const std::filesystem::path& blob_name,
                     std::size_t shard_index,
                     const std::vector<uint8_t>& shard) override;

    //! Downloads shard `shard_index` via signed HTTP GET; returns `std::nullopt` if missing or unreachable
    std::optional<std::vector<uint8_t>> read_shard(
        const std::filesystem::path& blob_name,
        std::size_t shard_index) override;

    //! Checks whether shard `shard_index` exists in its bucket via signed HTTP HEAD
    bool head_shard(const std::filesystem::path& blob_name, std::size_t shard_index);

    //! Returns the `S3BucketConfig` for shard slot `shard_index` (`0..2`)
    const S3BucketConfig& bucket_config(std::size_t shard_index) const;

private:
    std::array<S3BucketConfig, 3> buckets_; //!< Independent bucket configurations for shards 0, 1, and 2
};

/*!
    @brief Factory reading `BLINDVAULT_SHARD0_URL`, `BLINDVAULT_SHARD1_URL`, and `BLINDVAULT_SHARD2_URL`.
    @return Configured `S3MultiBucketShardBackend`, or `nullptr` if none of the env vars are set.
    @throws std::runtime_error If shard URLs are only partially configured or credentials are missing.
*/
std::shared_ptr<S3MultiBucketShardBackend> create_s3_shard_backend_from_env();

} // namespace vault_gateway
