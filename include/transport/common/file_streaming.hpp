/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/transport/common/file_streaming.hpp
    Purpose: Chunked file I/O utilities for streaming SHA-256 computation and file size queries.
*/

#pragma once
#include "iostream"
#include "array"
#include "vector"
#include "memory"
#include "string"
#include "stdexcept"
#include "fstream"
#include "openssl/evp.h"
using std::vector;
using std::size_t;
using std::string;
using std::unique_ptr;
using std::array;
using std::ifstream;
using std::runtime_error;
using std::ios;

/*!
 * @brief Utility class providing fixed-chunk streaming helpers for file integrity hashing and sizing.
 */
class FileStreamer {
public:
    static constexpr size_t CHUNK_SIZE = 64 * 1024; //!< Standard 64 KiB I/O and network streaming chunk size.

    //! RAII unique_ptr deleter alias for OpenSSL `EVP_MD_CTX` digest contexts.
    using EVP_MD_CTX_ptr = unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;

    /*!
     * @brief Computes the raw 32-byte SHA-256 digest of a file by streaming it in `CHUNK_SIZE` blocks.
     * @param file_path Path to the local file to hash.
     * @return 32-byte raw SHA-256 digest array.
     * @throws std::runtime_error If the file cannot be opened or any OpenSSL EVP call fails.
     */
    static array<uint8_t,32> compute_sha256(const string & file_path) {
      ifstream file(file_path,ios::binary);
        if (!file.is_open()) {
            throw runtime_error("File Streamer failed to open -> " + file_path);
        }
        EVP_MD_CTX_ptr md_ctx(EVP_MD_CTX_new(),&EVP_MD_CTX_free);
        if (!md_ctx) {
            throw runtime_error("FileStreamer: Failed to create OpenSSL EVP context");
        }
        if (EVP_DigestInit_ex(md_ctx.get(),EVP_sha256(),nullptr) != 1 ) {
            throw runtime_error("FleStreamer: Failed to initialize SHA256 Digest");
        }
        vector<char> BUFFER(CHUNK_SIZE);
        // Check gcount() alongside read() so the final partial chunk at EOF is still hashed
        while (file.read(BUFFER.data(), BUFFER.size()) || file.gcount() > 0) {
            if (EVP_DigestUpdate(md_ctx.get(), BUFFER.data(), static_cast<size_t>(file.gcount())) != 1) {
                throw runtime_error("FileStreamer: Failed to update SHA256 digest block");
            }
        }
        array<uint8_t,32> raw_hashes{};
        unsigned int hash_len = 0;
        if (EVP_DigestFinal_ex(md_ctx.get(),raw_hashes.data(),&hash_len) != 1) {
            throw runtime_error("FileStreamer: Failed to finalize SHA256 Digest");
        }
    return  raw_hashes;

    }

    /*!
     * @brief Returns the byte size of a local file by seeking to end-of-file in binary mode.
     * @param file_path Path to the local file to inspect.
     * @return File size in bytes.
     * @throws std::runtime_error If the file cannot be opened.
     */
    static uint64_t get_file_size(const string &file_path) {
        ifstream file(file_path,ios::binary | ios::ate);
        if (!file.is_open()) {
            throw runtime_error("FileStreamer: Unable to open file for size check");
        }
        return file.tellg();
    }
};
#ifndef P2P_SECURE_FILE_SHARING_FILE_STREAMING_HPP
#define P2P_SECURE_FILE_SHARING_FILE_STREAMING_HPP

#endif //P2P_SECURE_FILE_SHARING_FILE_STREAMING_HPP