/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: fuzz/fuzz_validation.cpp
    Purpose: libFuzzer property-testing harness for wire PacketHeader validation and
             cross-platform filename sanitization in validation.hpp.
*/

// libFuzzer calls LLVMFuzzerTestOneInput repeatedly with mutated byte strings, steering
// toward inputs that reach new code. Each input is split into:
//   - the first sizeof(PacketHeader) bytes treated as a network-supplied metadata header
//   - the remaining bytes treated as a network-supplied filename
// Invariants are checked on every input; any violation traps deliberately so libFuzzer
// persists the minimal crashing reproducer.
//
// Build: cmake -DP2P_BUILD_FUZZERS=ON with Clang.  Run: see the README.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <boost/endian/conversion.hpp>
#include "protocol.hpp"
#include "validation.hpp"

//
// Invariant Enforcement & Fuzzing Helpers
//

namespace {

/*!
 * @brief Reports a violated fuzzing invariant to stderr and traps immediately.
 * @param what Stringified condition that failed.
 * @note Uses `__builtin_trap()` so libFuzzer catches SIGILL/SIGTRAP and saves the crash input.
 */
[[noreturn]] void property_violated(const char* what) {
    std::fputs("PROPERTY VIOLATED: ", stderr);
    std::fputs(what, stderr);
    std::fputc('\n', stderr);
    __builtin_trap();
}

//! Asserts a fuzzing invariant in both debug and release/sanitized builds.
#define CHECK(cond) do { if (!(cond)) property_violated(#cond); } while (0)

/*!
 * @brief Fuzzes `validation::check_metadata_header()` and verifies post-conditions on `READY`.
 * @param data Raw fuzz input bytes.
 * @param size Length of @p data in bytes (short inputs are zero-padded into `PacketHeader`).
 */
void fuzz_header(const uint8_t* data, size_t size) {
    PacketHeader header{};
    std::memcpy(&header, data, std::min(size, sizeof(header)));   // short input = zero padded

    const AckStatus verdict = validation::check_metadata_header(header);

    // The verdict must always be one of the three statuses check_metadata_header is allowed to return
    CHECK(verdict == AckStatus::READY || verdict == AckStatus::BAD_REQUEST ||
          verdict == AckStatus::FILE_TOO_LARGE);

    if (verdict == AckStatus::READY) {
        // Every invariant the server relies on after returning READY must hold
        const uint32_t payload_len  = boost::endian::big_to_native(header.payload_len);
        const uint16_t filename_len = boost::endian::big_to_native(header.filename_len);
        const uint64_t file_size    = boost::endian::big_to_native(header.total_file_size);
        CHECK(header.msg_type == static_cast<uint8_t>(MessageType::METADATA));
        CHECK(filename_len >= 1);
        CHECK(filename_len <= validation::MAX_FILENAME_LEN);
        CHECK(payload_len == filename_len);
        CHECK(file_size <= validation::MAX_FILE_SIZE);
    }
}

/*!
 * @brief Checks whether a filename stem (before the first dot) is a Windows reserved DOS device name.
 * @param stem Filename prefix before the first `.` character.
 * @return True if @p stem matches `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, or `LPT1`–`LPT9`.
 */
bool is_reserved_windows_name(std::string stem) {
    // Windows strips trailing spaces before matching reserved device names
    while (!stem.empty() && stem.back() == ' ') stem.pop_back();
    for (char& c : stem) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") return true;
    return stem.size() == 4 && (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0) &&
           stem[3] >= '1' && stem[3] <= '9';
}

/*!
 * @brief Fuzzes `validation::sanitize_file_name()` and verifies cross-OS path-traversal safety.
 * @param data Raw fuzz input bytes interpreted as a candidate filename.
 * @param size Length of @p data in bytes.
 */
void fuzz_filename(const uint8_t* data, size_t size) {
    const std::string raw(reinterpret_cast<const char*>(data), size);
    std::string clean = "untouched";

    const bool accepted = validation::sanitize_file_name(raw, clean);

    if (!accepted) {
        CHECK(clean == "untouched");     // a refused name must not leak into the output
        return;
    }

    // Any accepted filename must be safe on Windows, macOS, and POSIX filesystems
    CHECK(clean == raw);
    CHECK(!clean.empty());
    CHECK(clean.size() <= validation::MAX_FILENAME_LEN);
    CHECK(clean.front() != '.');
    CHECK(clean.back() != '.' && clean.back() != ' ');

    for (unsigned char c : clean) {
        CHECK(c >= 0x20 && c != 0x7F);                       // no control characters, no NUL
        CHECK(std::string_view("<>:\"/\\|?*").find(static_cast<char>(c)) == std::string_view::npos);
    }

    CHECK(!is_reserved_windows_name(clean.substr(0, clean.find('.'))));

    // Confirm std::filesystem agrees the name is a single relative path component with no parent dir
    const std::filesystem::path path(clean);
    CHECK(path.filename().string() == clean);
    CHECK(!path.has_parent_path());
    CHECK(path.is_relative());
}

} // namespace

//
// libFuzzer Entry Point
//

/*!
 * @brief libFuzzer entry point exercising header validation and filename sanitization.
 * @param data Pointer to the fuzzer-generated byte buffer.
 * @param size Size of the buffer in bytes.
 * @return Always 0 (libFuzzer convention).
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    fuzz_header(data, size);
    fuzz_filename(data, size);
    if (size > sizeof(PacketHeader)) {          // also try "header, then filename" as the wire does
        fuzz_filename(data + sizeof(PacketHeader), size - sizeof(PacketHeader));
    }
    return 0;
}
