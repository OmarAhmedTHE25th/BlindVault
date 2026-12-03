/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: src/vault/at_rest_crypto.cpp
    Purpose: At-rest cryptographic primitives: memory-cleansing containers, atomic 0600 secret
             file I/O, RFC 3394 key wrapping, BVL2/BVL3 AES-256-GCM AEAD, and 2-of-3 erasure coding.
*/

#include "at_rest_crypto.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace vault_crypto {

//
// Internal AEAD Framing & Endianness Helpers
//

namespace {

std::atomic<detail::SecureStringWipeObserver> g_secure_string_wipe_observer{nullptr}; //!< Optional test hook notified after `OPENSSL_cleanse`.

//! Invoke the registered test wipe observer if one is installed.
void notify_secure_string_wipe(const char* buf, std::size_t len) noexcept {
    if (auto* obs = g_secure_string_wipe_observer.load(std::memory_order_acquire)) {
        obs(buf, len);
    }
}

//! Derive a unique 96-bit per-chunk GCM IV by XORing the big-endian 64-bit chunk index into `base_iv[4..11]`.
std::array<uint8_t, IV_LEN> derive_chunk_iv(const std::array<uint8_t, IV_LEN>& base_iv, uint64_t idx) {
    std::array<uint8_t, IV_LEN> iv = base_iv;
    for (int j = 0; j < 8; ++j) {
        iv[4 + j] ^= static_cast<uint8_t>((idx >> (56 - j * 8)) & 0xFF);
    }
    return iv;
}

//! Build BVL3 per-chunk AAD (`blob_name || be64(chunk_idx) || is_final`) to prevent reordering/truncation.
std::vector<uint8_t> build_chunk_aad(std::string_view blob_name, uint64_t idx, bool is_final) {
    std::vector<uint8_t> aad;
    aad.reserve(blob_name.size() + 9);
    aad.insert(aad.end(),
               reinterpret_cast<const uint8_t*>(blob_name.data()),
               reinterpret_cast<const uint8_t*>(blob_name.data()) + blob_name.size());
    for (int j = 0; j < 8; ++j) {
        aad.push_back(static_cast<uint8_t>((idx >> (56 - j * 8)) & 0xFF));
    }
    aad.push_back(is_final ? 0x01 : 0x00);
    return aad;
}

//! Write a 32-bit unsigned integer in big-endian byte order to `dst[0..3]`.
void put_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(v & 0xFF);
}

//! Read a 32-bit unsigned integer in big-endian byte order from `src[0..3]`.
uint32_t get_u32_be(const uint8_t* src) {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

} // namespace

//
// Process Hardening, CSPRNG & Hex Encoding
//

//! Disable core dumps (`RLIMIT_CORE = 0`) on POSIX so secret keys are not written to disk on crash.
void harden_process_memory() {
#ifndef _WIN32
    rlimit rl{0, 0};
    setrlimit(RLIMIT_CORE, &rl);
#endif
}

//! Generate a cryptographically random 256-bit `SecretKey` via OpenSSL `RAND_bytes`.
SecretKey generate_key() {
    SecretKey key;
    if (RAND_bytes(key.data(), SecretKey::size()) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed");
    }
    return key;
}

//! Encode a byte buffer as a lowercase hexadecimal string.
std::string bytes_to_hex(const uint8_t* data, std::size_t len) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0x0F]);
    }
    return out;
}

//! Decode an even-length hexadecimal string into raw bytes, throwing on invalid characters.
std::vector<uint8_t> hex_to_bytes(const std::string& hex_str) {
    if (hex_str.size() % 2 != 0) throw std::runtime_error("vault_crypto: odd hex length");
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        throw std::runtime_error("vault_crypto: invalid hex character");
    };
    std::vector<uint8_t> out(hex_str.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nibble(hex_str[i * 2]) << 4) | nibble(hex_str[i * 2 + 1]));
    }
    return out;
}

//
// SecureString — Zeroizing Heap String Buffer
//

//! Allocate an optional zero-initialized heap buffer of `initial_cap` bytes.
SecureString::SecureString(std::size_t initial_cap) {
    if (initial_cap > 0) {
        buf_ = new char[initial_cap];
        std::memset(buf_, 0, initial_cap);
        cap_ = initial_cap;
    }
}

//! Cleanse and release the underlying heap buffer on destruction.
SecureString::~SecureString() {
    wipe_and_release();
}

//! Move-construct by stealing the buffer pointer and zeroing the moved-from instance.
SecureString::SecureString(SecureString&& other) noexcept
    : buf_(other.buf_), size_(other.size_), cap_(other.cap_) {
    other.buf_ = nullptr;
    other.size_ = 0;
    other.cap_ = 0;
}

//! Move-assign by cleansing the current buffer before taking ownership of `other`.
SecureString& SecureString::operator=(SecureString&& other) noexcept {
    if (this != &other) {
        wipe_and_release();
        buf_ = other.buf_;
        size_ = other.size_;
        cap_ = other.cap_;
        other.buf_ = nullptr;
        other.size_ = 0;
        other.cap_ = 0;
    }
    return *this;
}

//! Cleanse the entire allocated capacity with `OPENSSL_cleanse` and free the buffer.
void SecureString::wipe_and_release() noexcept {
    if (buf_) {
        if (cap_ > 0) {
            OPENSSL_cleanse(buf_, cap_);
            notify_secure_string_wipe(buf_, cap_);
        }
        delete[] buf_;
        buf_ = nullptr;
    }
    size_ = 0;
    cap_ = 0;
}

//! Cleanse the entire allocated capacity while retaining the allocation for reuse.
void SecureString::cleanse() noexcept {
    if (buf_ && cap_ > 0) {
        OPENSSL_cleanse(buf_, cap_);
        notify_secure_string_wipe(buf_, cap_);
    }
    size_ = 0;
}

//! Cleanse only the active prefix `[0..size_)` and reset `size_` to 0.
void SecureString::clear() noexcept {
    if (buf_ && size_ > 0) {
        OPENSSL_cleanse(buf_, size_);
    }
    size_ = 0;
}

//! Grow capacity to `new_cap`, copying active bytes and cleansing the old buffer before freeing it.
void SecureString::reserve(std::size_t new_cap) {
    if (new_cap <= cap_) return;
    char* new_buf = new char[new_cap];
    std::memset(new_buf, 0, new_cap);
    if (buf_) {
        if (size_ > 0) {
            std::memcpy(new_buf, buf_, size_);
        }
        // Wipe the previous allocation before delete[] so reallocated secrets do not linger on the heap.
        OPENSSL_cleanse(buf_, cap_);
        notify_secure_string_wipe(buf_, cap_);
        delete[] buf_;
    }
    buf_ = new_buf;
    cap_ = new_cap;
}

//! Append `len` bytes from `data`, growing geometrically when capacity is exceeded.
void SecureString::append(const char* data, std::size_t len) {
    if (len == 0) return;
    const std::size_t needed = size_ + len;
    if (needed > cap_) {
        std::size_t next_cap = std::max<std::size_t>(cap_ * 2, 64);
        if (next_cap < needed) next_cap = needed;
        reserve(next_cap);
    }
    std::memcpy(buf_ + size_, data, len);
    size_ += len;
}

//! Append a `std::string_view` to the secure buffer.
void SecureString::append(std::string_view sv) {
    append(sv.data(), sv.size());
}

//! Append a single character to the secure buffer.
void SecureString::push_back(char c) {
    append(&c, 1);
}

namespace detail {

//! Install or clear a test observer invoked whenever `SecureString` cleanses a buffer.
void set_secure_string_wipe_observer_for_test(SecureStringWipeObserver obs) noexcept {
    g_secure_string_wipe_observer.store(obs, std::memory_order_release);
}

} // namespace detail

//
// Atomic 0600 Secret File I/O (POSIX & Win32)
//

#ifndef _WIN32
namespace detail {

namespace {

//! Default POSIX `open(2)` syscall wrapper.
int default_open_wrapper(const char* path, int flags, unsigned int mode) {
    return ::open(path, flags, static_cast<mode_t>(mode));
}

//! Default POSIX `write(2)` syscall wrapper.
ssize_t default_write_wrapper(int fd, const void* buf, std::size_t count) {
    return ::write(fd, buf, count);
}

//! Default POSIX `fsync(2)` syscall wrapper.
int default_fsync_wrapper(int fd) {
    return ::fsync(fd);
}

//! Default POSIX `close(2)` syscall wrapper.
int default_close_wrapper(int fd) {
    return ::close(fd);
}

//! Default POSIX `rename(2)` syscall wrapper.
int default_rename_wrapper(const char* oldpath, const char* newpath) {
    return ::rename(oldpath, newpath);
}

//! Default POSIX `unlink(2)` syscall wrapper.
int default_unlink_wrapper(const char* path) {
    return ::unlink(path);
}

//! Generate a random hidden sibling temporary path `.filename.tmp.<16-hex>` in the target's directory.
std::string make_temp_secret_path(const std::filesystem::path& target_path) {
    std::array<uint8_t, 8> rnd{};
    if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed while creating temp filename");
    }
    const std::filesystem::path dir =
        target_path.parent_path().empty() ? std::filesystem::path(".") : target_path.parent_path();
    const std::string name =
        "." + target_path.filename().string() + ".tmp." + bytes_to_hex(rnd.data(), rnd.size());
    return (dir / name).string();
}

//! Format a diagnostic message including the operation prefix, failing syscall step, path, and `errno`.
std::string format_errno_msg(const char* prefix, const char* step, const std::string& path_str, int err_num) {
    return std::string("vault_crypto: ") + prefix + " " + step + " failed for '" +
           path_str + "' (errno=" + std::to_string(err_num) + ": " + std::strerror(err_num) + ")";
}

/*!
 * @brief Atomically stream secret data to disk on POSIX with 0600 permissions and full fsync durability.
 * @param path      Final target file path.
 * @param op_prefix Operation label used in error messages.
 * @param producer  Callback receiving a `write_chunk` sink to emit plaintext/ciphertext bytes.
 * @param ops       Injectable POSIX syscall table (enables fault-injection unit tests).
 * @throws std::invalid_argument if any function pointer in `ops` is null.
 * @throws std::runtime_error on `open`, `write`, `fsync`, `close`, `rename`, or parent-dir `fsync` failure.
 */
void write_secret_file_0600_stream_posix(
    const std::filesystem::path& path,
    const char* op_prefix,
    const std::function<void(const std::function<void(std::string_view)>&)>& producer,
    const detail::PosixFileOps& ops) {
    if (!ops.open_fn || !ops.write_fn || !ops.fsync_fn ||
        !ops.close_fn || !ops.rename_fn || !ops.unlink_fn) {
        throw std::invalid_argument("vault_crypto: PosixFileOps contains a null function pointer");
    }

    int create_flags = O_CREAT | O_EXCL | O_WRONLY;
#ifdef O_NOFOLLOW
    create_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    create_flags |= O_CLOEXEC;
#endif

    // 1. Atomically create an exclusive temporary file with 0600 permissions at creation time.
    int fd = -1;
    std::string tmp_str;
    int open_err = 0;
    constexpr int kMaxCreateAttempts = 16;
    for (int attempt = 0; attempt < kMaxCreateAttempts; ++attempt) {
        tmp_str = make_temp_secret_path(path);
        fd = ops.open_fn(tmp_str.c_str(), create_flags, 0600u);
        if (fd >= 0) {
            open_err = 0;
            break;
        }
        open_err = errno;
        if (open_err == EEXIST || open_err == EINTR) {
            continue;
        }
        throw std::runtime_error(
            format_errno_msg(op_prefix, "open(O_CREAT|O_EXCL, 0600)", tmp_str, open_err));
    }
    if (fd < 0) {
        throw std::runtime_error(
            format_errno_msg(op_prefix, "open(O_CREAT|O_EXCL, 0600)", tmp_str, open_err));
    }

    auto cleanup_fd_and_tmp = [&](int& open_fd) noexcept {
        if (open_fd >= 0) {
            (void)ops.close_fn(open_fd);
            open_fd = -1;
        }
        (void)ops.unlink_fn(tmp_str.c_str());
    };

    // 2. Stream producer chunks with partial-write and EINTR handling; clean up on any throw.
    auto write_chunk = [&](std::string_view chunk) {
        std::size_t total_written = 0;
        while (total_written < chunk.size()) {
            const ssize_t written = ops.write_fn(
                fd, chunk.data() + total_written, chunk.size() - total_written);
            if (written < 0) {
                const int write_err = errno;
                if (write_err == EINTR) {
                    continue;
                }
                throw std::runtime_error(format_errno_msg(op_prefix, "write", tmp_str, write_err));
            }
            if (written == 0) {
                const int write_zero_err = EIO;
                throw std::runtime_error(
                    format_errno_msg(op_prefix, "write (zero-byte progress)", tmp_str, write_zero_err));
            }
            total_written += static_cast<std::size_t>(written);
        }
    };

    try {
        producer(write_chunk);
    } catch (...) {
        cleanup_fd_and_tmp(fd);
        throw;
    }

    // 3. Flush file data & metadata to stable storage prior to closing and renaming.
    for (;;) {
        if (ops.fsync_fn(fd) == 0) {
            break;
        }
        const int fsync_err = errno;
        if (fsync_err == EINTR) {
            continue;
        }
        cleanup_fd_and_tmp(fd);
        throw std::runtime_error(format_errno_msg(op_prefix, "fsync(file)", tmp_str, fsync_err));
    }

    // 4. Explicitly check close() before rename so deferred I/O errors are never lost.
    const int close_rc = ops.close_fn(fd);
    fd = -1;
    if (close_rc != 0) {
        const int close_err = errno;
        (void)ops.unlink_fn(tmp_str.c_str());
        throw std::runtime_error(format_errno_msg(op_prefix, "close(file)", tmp_str, close_err));
    }

    // 5. Atomically replace target path via rename().
    const std::string target_str = path.string();
    if (ops.rename_fn(tmp_str.c_str(), target_str.c_str()) != 0) {
        const int rename_err = errno;
        (void)ops.unlink_fn(tmp_str.c_str());
        throw std::runtime_error(format_errno_msg(op_prefix, "rename", target_str, rename_err));
    }

    // 6. fsync() the parent directory so the atomic directory entry update is durable.
    const std::filesystem::path parent =
        path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
    const std::string dir_str = parent.string();
    int dir_flags = O_RDONLY;
#ifdef O_DIRECTORY
    dir_flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    dir_flags |= O_CLOEXEC;
#endif

    int dir_fd = -1;
    for (;;) {
        dir_fd = ops.open_fn(dir_str.c_str(), dir_flags, 0u);
        if (dir_fd >= 0) {
            break;
        }
        const int dir_open_err = errno;
        if (dir_open_err == EINTR) {
            continue;
        }
        throw std::runtime_error(format_errno_msg(op_prefix, "open(parent_dir)", dir_str, dir_open_err));
    }

    for (;;) {
        if (ops.fsync_fn(dir_fd) == 0) {
            break;
        }
        const int dir_fsync_err = errno;
        if (dir_fsync_err == EINTR) {
            continue;
        }
        (void)ops.close_fn(dir_fd);
        throw std::runtime_error(
            format_errno_msg(op_prefix, "fsync(parent_dir)", dir_str, dir_fsync_err));
    }

    if (ops.close_fn(dir_fd) != 0) {
        const int dir_close_err = errno;
        throw std::runtime_error(
            format_errno_msg(op_prefix, "close(parent_dir)", dir_str, dir_close_err));
    }
}

} // namespace

//! Return the default POSIX syscall table backed by standard libc/POSIX functions.
PosixFileOps default_posix_file_ops() noexcept {
    return PosixFileOps{
        &default_open_wrapper,
        &default_write_wrapper,
        &default_fsync_wrapper,
        &default_close_wrapper,
        &default_rename_wrapper,
        &default_unlink_wrapper
    };
}

//! Atomically write `content` to `path` with 0600 permissions using the provided POSIX syscall table.
void write_secret_file_0600_posix(const std::filesystem::path& path,
                                  std::string_view content,
                                  const PosixFileOps& ops) {
    write_secret_file_0600_stream_posix(
        path,
        "write_secret_file_0600",
        [&](const std::function<void(std::string_view)>& write_chunk) {
            if (!content.empty()) {
                write_chunk(content);
            }
        },
        ops);
}

//! Stream-decrypt a BVL2/BVL3 container directly into an atomic 0600 POSIX file.
void decrypt_stream_to_file_atomic_posix(std::istream& in, std::size_t total_len,
                                         const SecretKey& dek, std::string_view blob_name,
                                         const std::filesystem::path& output_path,
                                         const PosixFileOps& ops) {
    write_secret_file_0600_stream_posix(
        output_path,
        "decrypt_stream_to_file_atomic",
        [&](const std::function<void(std::string_view)>& write_chunk) {
            decrypt_stream_auto(in, total_len, dek, blob_name, write_chunk);
        },
        ops);
}

} // namespace detail
#endif

#ifdef _WIN32
namespace {

/*!
 * @brief Atomically stream secret data to disk on Windows with a protected owner+SYSTEM DACL.
 * @param path      Final destination file path.
 * @param op_prefix Operation label included in Win32 error messages.
 * @param producer  Callback emitting plaintext/ciphertext chunks into `write_chunk`.
 * @throws std::runtime_error on token/ACL setup, exclusive `CreateFileW`, `WriteFile`,
 *         `FlushFileBuffers`, `CloseHandle`, or `MoveFileExW` failure.
 */
void write_secret_file_0600_stream_win32(
    const std::filesystem::path& path,
    const char* op_prefix,
    const std::function<void(const std::function<void(std::string_view)>&)>& producer) {
    //! RAII closer for Win32 kernel `HANDLE`s.
    struct HandleCloser {
        HANDLE h = INVALID_HANDLE_VALUE; //!< Managed Win32 handle.
        ~HandleCloser() {
            if (h != INVALID_HANDLE_VALUE && h != nullptr) {
                CloseHandle(h);
            }
        }
    };
    //! RAII guard freeing `LocalAlloc`-allocated Win32 ACL buffers.
    struct LocalMemGuard {
        HLOCAL ptr = nullptr; //!< Managed local memory pointer.
        ~LocalMemGuard() {
            if (ptr) LocalFree(ptr);
        }
    };

    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " OpenProcessToken failed (win32=" + std::to_string(err) + ")");
    }
    HandleCloser token_guard{raw_token};

    DWORD token_info_len = 0;
    GetTokenInformation(raw_token, TokenUser, nullptr, 0, &token_info_len);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || token_info_len == 0) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " GetTokenInformation(TokenUser size) failed (win32=" + std::to_string(err) + ")");
    }

    std::vector<uint8_t> token_user_buf(token_info_len);
    if (!GetTokenInformation(raw_token, TokenUser, token_user_buf.data(), token_info_len, &token_info_len)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " GetTokenInformation(TokenUser) failed (win32=" + std::to_string(err) + ")");
    }
    auto* token_user = reinterpret_cast<TOKEN_USER*>(token_user_buf.data());

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system_sid_buf{};
    DWORD system_sid_len = static_cast<DWORD>(system_sid_buf.size());
    PSID system_sid = reinterpret_cast<PSID>(system_sid_buf.data());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid, &system_sid_len)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " CreateWellKnownSid(WinLocalSystemSid) failed (win32=" + std::to_string(err) + ")");
    }

    // Build an explicit DACL granting read/write only to the current user SID and LocalSystem.
    std::array<EXPLICIT_ACCESS_W, 2> ea{};
    ea[0].grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(token_user->User.Sid);

    ea[1].grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(system_sid);

    PACL raw_dacl = nullptr;
    const DWORD acl_rc = SetEntriesInAclW(static_cast<ULONG>(ea.size()), ea.data(), nullptr, &raw_dacl);
    if (acl_rc != ERROR_SUCCESS || !raw_dacl) {
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " SetEntriesInAclW failed (win32=" + std::to_string(acl_rc) + ")");
    }
    LocalMemGuard dacl_guard{raw_dacl};

    SECURITY_DESCRIPTOR sd{};
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " InitializeSecurityDescriptor failed (win32=" + std::to_string(err) + ")");
    }
    if (!SetSecurityDescriptorDacl(&sd, TRUE, raw_dacl, FALSE)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " SetSecurityDescriptorDacl failed (win32=" + std::to_string(err) + ")");
    }
    // Mark SE_DACL_PROTECTED so parent directory ACE inheritance cannot broaden file access.
    if (!SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed (win32=" +
            std::to_string(err) + ")");
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    HANDLE h = INVALID_HANDLE_VALUE;
    std::filesystem::path tmp;
    DWORD create_err = 0;
    constexpr int kMaxCreateAttempts = 16;
    const std::filesystem::path dir =
        path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
    for (int attempt = 0; attempt < kMaxCreateAttempts; ++attempt) {
        std::array<uint8_t, 8> rnd{};
        if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
            throw std::runtime_error("vault_crypto: RAND_bytes failed while creating temp filename");
        }
        tmp = dir / ("." + path.filename().string() + ".tmp." + bytes_to_hex(rnd.data(), rnd.size()));
        h = CreateFileW(
            tmp.c_str(),
            GENERIC_WRITE,
            0, // Exclusive access (no sharing)
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            create_err = 0;
            break;
        }
        create_err = GetLastError();
        if (create_err == ERROR_FILE_EXISTS) {
            continue;
        }
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " CreateFileW(CREATE_NEW) failed for '" + tmp.string() +
            "' (win32=" + std::to_string(create_err) + ")");
    }
    if (h == INVALID_HANDLE_VALUE) {
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " CreateFileW(CREATE_NEW) failed for '" + tmp.string() +
            "' (win32=" + std::to_string(create_err) + ")");
    }

    auto cleanup_handle_and_tmp = [&]() noexcept {
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            h = INVALID_HANDLE_VALUE;
        }
        DeleteFileW(tmp.c_str());
    };

    auto write_chunk = [&](std::string_view chunk) {
        std::size_t total_written = 0;
        while (total_written < chunk.size()) {
            const DWORD part = static_cast<DWORD>(
                std::min<std::size_t>(chunk.size() - total_written, 0x7FFFFFFFu));
            DWORD written = 0;
            if (!WriteFile(h, chunk.data() + total_written, part, &written, nullptr) || written == 0) {
                const DWORD write_err = GetLastError();
                throw std::runtime_error(
                    std::string("vault_crypto: ") + op_prefix +
                    " WriteFile failed for '" + tmp.string() +
                    "' (win32=" + std::to_string(write_err) + ")");
            }
            total_written += static_cast<std::size_t>(written);
        }
    };

    try {
        producer(write_chunk);
    } catch (...) {
        cleanup_handle_and_tmp();
        throw;
    }

    if (!FlushFileBuffers(h)) {
        const DWORD flush_err = GetLastError();
        cleanup_handle_and_tmp();
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " FlushFileBuffers failed for '" + tmp.string() +
            "' (win32=" + std::to_string(flush_err) + ")");
    }

    const BOOL closed = CloseHandle(h);
    h = INVALID_HANDLE_VALUE;
    if (!closed) {
        const DWORD close_err = GetLastError();
        DeleteFileW(tmp.c_str());
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " CloseHandle failed for '" + tmp.string() +
            "' (win32=" + std::to_string(close_err) + ")");
    }

    // Atomically replace target with write-through so the new directory entry hits disk.
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD move_err = GetLastError();
        DeleteFileW(tmp.c_str());
        throw std::runtime_error(
            std::string("vault_crypto: ") + op_prefix +
            " MoveFileExW failed for '" + path.string() +
            "' (win32=" + std::to_string(move_err) + ")");
    }
}

} // namespace
#endif

//! Atomically persist `content` to `path` with owner-only permissions (0600 on POSIX, protected DACL on Win32).
void write_secret_file_0600(const std::filesystem::path& path, std::string_view content) {
#ifndef _WIN32
    detail::write_secret_file_0600_posix(path, content, detail::default_posix_file_ops());
#else
    write_secret_file_0600_stream_win32(
        path,
        "write_secret_file_0600",
        [&](const std::function<void(std::string_view)>& write_chunk) {
            if (!content.empty()) {
                write_chunk(content);
            }
        });
#endif
}

//
// HMAC-SHA256, Subkey Derivation & RFC 3394 Key Wrapping
//

//! Compute HMAC-SHA256 over `message` and return the 64-character lowercase hex digest.
std::string hmac_sha256_hex(const uint8_t* key, std::size_t key_len, std::string_view message) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(),
              key, static_cast<int>(key_len),
              reinterpret_cast<const unsigned char*>(message.data()), message.size(),
              digest, &len) || len != 32) {
        throw std::runtime_error("vault_crypto: HMAC-SHA256 failed");
    }
    return bytes_to_hex(digest, len);
}

//! Derive a domain-separated 256-bit subkey via `HMAC-SHA256(master_key, context_label)`.
SecretKey derive_subkey(const SecretKey& master_key, std::string_view context_label) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(),
              master_key.data(), SecretKey::size(),
              reinterpret_cast<const unsigned char*>(context_label.data()), context_label.size(),
              digest, &len) || len != KEY_LEN) {
        throw std::runtime_error("vault_crypto: derive_subkey HMAC-SHA256 failed");
    }
    SecretKey subkey;
    std::memcpy(subkey.data(), digest, KEY_LEN);
    OPENSSL_cleanse(digest, sizeof(digest));
    return subkey;
}

//! Compare two hex-encoded digests in constant time using `CRYPTO_memcmp`.
bool constant_time_hex_equal(const std::string& hex_a, const std::string& hex_b) {
    if (hex_a.size() != hex_b.size() || hex_a.empty()) return false;
    try {
        const auto bytes_a = hex_to_bytes(hex_a);
        const auto bytes_b = hex_to_bytes(hex_b);
        return bytes_a.size() == bytes_b.size() &&
               CRYPTO_memcmp(bytes_a.data(), bytes_b.data(), bytes_a.size()) == 0;
    } catch (...) {
        return false;
    }
}

/*!
 * @brief Wrap a 256-bit DEK under `master_kek` using AES-256 Key Wrap (RFC 3394).
 * @param dek        Data-encryption key to wrap.
 * @param master_kek 256-bit key-encryption key.
 * @return 80-character lowercase hex string encoding the 40-byte wrapped DEK.
 * @throws std::runtime_error on OpenSSL cipher context or wrapping failure.
 */
std::string wrap_dek_hex(const SecretKey& dek, const SecretKey& master_kek) {
    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("vault_crypto: EVP_CIPHER_CTX_new failed");

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_wrap(), nullptr, master_kek.data(), nullptr) != 1) {
        throw std::runtime_error("vault_crypto: EVP_aes_256_wrap init failed");
    }

    std::array<uint8_t, WRAPPED_KEY_LEN> wrapped{};
    int out_len = 0;
    if (EVP_EncryptUpdate(ctx.get(), wrapped.data(), &out_len, dek.data(), static_cast<int>(KEY_LEN)) != 1) {
        throw std::runtime_error("vault_crypto: key wrap update failed");
    }
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), wrapped.data() + out_len, &final_len) != 1 ||
        static_cast<std::size_t>(out_len + final_len) != WRAPPED_KEY_LEN) {
        throw std::runtime_error("vault_crypto: key wrap final failed");
    }
    return bytes_to_hex(wrapped.data(), wrapped.size());
}

/*!
 * @brief Unwrap a hex-encoded RFC 3394 DEK under `master_kek` with built-in integrity check.
 * @param wrapped_hex 80-character hex string representing the 40-byte wrapped key.
 * @param master_kek  256-bit key-encryption key.
 * @return Unwrapped 256-bit `SecretKey`.
 * @throws std::runtime_error if the length is invalid or the RFC 3394 ICV check fails.
 */
SecretKey unwrap_dek_hex(const std::string& wrapped_hex, const SecretKey& master_kek) {
    const auto wrapped = hex_to_bytes(wrapped_hex);
    if (wrapped.size() != WRAPPED_KEY_LEN) {
        throw std::runtime_error("vault_crypto: invalid wrapped DEK length");
    }

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("vault_crypto: EVP_CIPHER_CTX_new failed");

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_wrap(), nullptr, master_kek.data(), nullptr) != 1) {
        throw std::runtime_error("vault_crypto: EVP_aes_256_wrap decrypt init failed");
    }

    SecretKey dek;
    int out_len = 0;
    if (EVP_DecryptUpdate(ctx.get(), dek.data(), &out_len, wrapped.data(), static_cast<int>(wrapped.size())) != 1) {
        throw std::runtime_error("vault_crypto: DEK unwrap integrity check failed (wrong KEK or tampered)");
    }
    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), dek.data() + out_len, &final_len) != 1 ||
        static_cast<std::size_t>(out_len + final_len) != KEY_LEN) {
        throw std::runtime_error("vault_crypto: DEK unwrap final failed");
    }
    return dek;
}

//
// Traffic-Analysis Padding & BVL2 Single-Shot AEAD
//

/*!
 * @brief Pad `plaintext` to a multiple of `align` bytes with an 8-byte big-endian length prefix.
 * @param plaintext Raw plaintext pointer.
 * @param len       Plaintext length in bytes.
 * @param align     Target bucket alignment (default 64 KiB) to obscure payload size.
 * @return Zeroizing `SecretBuffer` filled with `[be64(len) || plaintext || CSPRNG padding]`.
 * @throws std::runtime_error if `RAND_bytes` fails while generating random padding.
 */
SecretBuffer pad_to_bucket(const uint8_t* plaintext, std::size_t len, std::size_t align) {
    const std::size_t raw_total = 8 + len;
    const std::size_t rem = raw_total % align;
    const std::size_t padded_total = (rem == 0) ? raw_total : (raw_total + (align - rem));

    SecretBuffer buf(padded_total);
    auto& v = buf.vec();
    const auto len64 = static_cast<uint64_t>(len);
    for (int i = 0; i < 8; ++i) {
        v[i] = static_cast<uint8_t>((len64 >> (56 - i * 8)) & 0xFF);
    }
    if (len > 0) {
        std::memcpy(v.data() + 8, plaintext, len);
    }
    const std::size_t pad_len = padded_total - raw_total;
    if (pad_len > 0 && RAND_bytes(v.data() + raw_total, static_cast<int>(pad_len)) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed while padding bucket");
    }
    return buf;
}

//! Strip random bucket padding using the 8-byte big-endian length prefix, validating bounds.
SecretBuffer unpad_from_bucket(const SecretBuffer& padded) {
    const auto& v = padded.vec();
    if (v.size() < 8) throw std::runtime_error("vault_crypto: padded payload too short");
    uint64_t len64 = 0;
    for (int i = 0; i < 8; ++i) {
        len64 = (len64 << 8) | static_cast<uint64_t>(v[i]);
    }
    if (len64 > v.size() - 8) {
        throw std::runtime_error("vault_crypto: corrupted bucket length prefix");
    }
    SecretBuffer out(static_cast<std::size_t>(len64));
    if (len64 > 0) {
        std::memcpy(out.vec().data(), v.data() + 8, static_cast<std::size_t>(len64));
    }
    return out;
}

/*!
 * @brief Encrypt a buffer into a `BVL2` AES-256-GCM envelope with optional 64 KiB bucket padding.
 * @param plaintext     Raw plaintext pointer.
 * @param plaintext_len Plaintext byte length.
 * @param dek           256-bit data-encryption key.
 * @param pad_traffic   If true, pad plaintext to a 64 KiB bucket prior to encryption.
 * @param aad           Optional additional authenticated data bound into the GCM tag.
 * @return Wire envelope: `MAGIC ("BVL2") || IV (12 B) || GCM Tag (16 B) || Ciphertext`.
 * @throws std::runtime_error on CSPRNG or OpenSSL AES-256-GCM failure.
 */
std::vector<uint8_t> encrypt_envelope(const uint8_t* plaintext, std::size_t plaintext_len,
                                      const SecretKey& dek, bool pad_traffic,
                                      std::string_view aad) {
    SecretBuffer prepared;
    const uint8_t* src_ptr = plaintext;
    std::size_t src_len = plaintext_len;
    if (pad_traffic) {
        prepared = pad_to_bucket(plaintext, plaintext_len);
        src_ptr = prepared.vec().data();
        src_len = prepared.vec().size();
    }

    std::array<uint8_t, IV_LEN> iv{};
    if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed for GCM IV");
    }

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("vault_crypto: failed to allocate EVP_CIPHER_CTX");

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(IV_LEN), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, dek.data(), iv.data()) != 1) {
        throw std::runtime_error("vault_crypto: AES-256-GCM init failed");
    }
    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &aad_len,
                              reinterpret_cast<const uint8_t*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("vault_crypto: AES-256-GCM AAD update failed");
        }
    }

    std::vector<uint8_t> out(HEADER_LEN + src_len);
    std::memcpy(out.data(), MAGIC.data(), MAGIC.size());
    std::memcpy(out.data() + MAGIC.size(), iv.data(), IV_LEN);

    int out_len = 0;
    if (src_len > 0) {
        if (EVP_EncryptUpdate(ctx.get(), out.data() + HEADER_LEN, &out_len,
                              src_ptr, static_cast<int>(src_len)) != 1) {
            throw std::runtime_error("vault_crypto: AES-256-GCM encrypt update failed");
        }
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + HEADER_LEN + out_len, &final_len) != 1) {
        throw std::runtime_error("vault_crypto: AES-256-GCM encrypt final failed");
    }
    out.resize(HEADER_LEN + static_cast<std::size_t>(out_len + final_len));

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(TAG_LEN),
                            out.data() + MAGIC.size() + IV_LEN) != 1) {
        throw std::runtime_error("vault_crypto: failed to extract GCM tag");
    }
    return out;
}

//! Convenience overload of `encrypt_envelope` accepting a `std::string` plaintext.
std::vector<uint8_t> encrypt_envelope(const std::string& plaintext, const SecretKey& dek,
                                      bool pad_traffic, std::string_view aad) {
    return encrypt_envelope(reinterpret_cast<const uint8_t*>(plaintext.data()),
                            plaintext.size(), dek, pad_traffic, aad);
}

/*!
 * @brief Authenticate and decrypt a `BVL2` AES-256-GCM envelope into a zeroizing `SecretBuffer`.
 * @param envelope      Pointer to the raw `BVL2` envelope bytes.
 * @param envelope_len  Total envelope length in bytes.
 * @param dek           256-bit data-encryption key.
 * @param unpad_traffic If true, strip 64 KiB bucket padding after GCM authentication succeeds.
 * @param aad           Optional AAD that must match the value supplied during encryption.
 * @return Authenticated plaintext in a `SecretBuffer`.
 * @throws std::runtime_error if the header is invalid or GCM tag verification fails.
 */
SecretBuffer decrypt_envelope(const uint8_t* envelope, std::size_t envelope_len,
                              const SecretKey& dek, bool unpad_traffic,
                              std::string_view aad) {
    if (envelope_len < HEADER_LEN || std::memcmp(envelope, MAGIC.data(), MAGIC.size()) != 0) {
        throw std::runtime_error("vault_crypto: invalid or truncated BVL2 envelope");
    }

    const uint8_t* iv_ptr  = envelope + MAGIC.size();
    const uint8_t* tag_ptr = iv_ptr + IV_LEN;
    const uint8_t* ct_ptr  = envelope + HEADER_LEN;
    const std::size_t ct_len = envelope_len - HEADER_LEN;

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("vault_crypto: failed to allocate EVP_CIPHER_CTX");

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(IV_LEN), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, dek.data(), iv_ptr) != 1) {
        throw std::runtime_error("vault_crypto: AES-256-GCM decrypt init failed");
    }
    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &aad_len,
                              reinterpret_cast<const uint8_t*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("vault_crypto: AES-256-GCM AAD update failed");
        }
    }

    SecretBuffer decrypted(ct_len);
    int out_len = 0;
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), decrypted.vec().data(), &out_len,
                              ct_ptr, static_cast<int>(ct_len)) != 1) {
            throw std::runtime_error("vault_crypto: AES-256-GCM decrypt update failed");
        }
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(TAG_LEN),
                            const_cast<uint8_t*>(tag_ptr)) != 1) {
        throw std::runtime_error("vault_crypto: failed to set GCM tag");
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), decrypted.vec().data() + out_len, &final_len) != 1) {
        throw std::runtime_error("vault_crypto: GCM authentication failed (tampered or wrong key)");
    }
    decrypted.vec().resize(static_cast<std::size_t>(out_len + final_len));

    if (unpad_traffic) {
        return unpad_from_bucket(decrypted);
    }
    return decrypted;
}

//
// BVL3 Streaming Chunked AEAD
//

/*!
 * @brief Initialize a BVL3 streaming encryptor and write the 32-byte container header.
 * @param out       Destination binary output stream.
 * @param dek       256-bit data-encryption key (copied into a cleansing member).
 * @param blob_name Blob identifier bound into every frame's AAD.
 * @throws std::runtime_error if base IV generation or header write fails.
 */
Bvl3StreamEncryptor::Bvl3StreamEncryptor(std::ostream& out, const SecretKey& dek, std::string_view blob_name)
    : out_(out), blob_name_(blob_name), frame_buf_(BVL3_FRAME_BYTES) {
    std::memcpy(dek_.data(), dek.data(), KEY_LEN);
    pending_.vec().reserve(BVL3_MAX_CHUNK_PLAIN);
    if (RAND_bytes(base_iv_.data(), static_cast<int>(base_iv_.size())) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed for BVL3 base IV");
    }

    std::array<uint8_t, BVL3_HEADER_LEN> hdr{};
    std::memcpy(hdr.data(), MAGIC_BVL3.data(), MAGIC_BVL3.size());
    std::memcpy(hdr.data() + 4, base_iv_.data(), IV_LEN);
    put_u32_be(hdr.data() + 16, static_cast<uint32_t>(BVL3_FRAME_BYTES));
    // bytes [20..31] reserved flags = 0
    out_.write(reinterpret_cast<const char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
    if (!out_) throw std::runtime_error("vault_crypto: failed writing BVL3 header");
    total_written_ += hdr.size();
}

//! Cleanse the DEK, pending plaintext chunk, and base IV on destruction.
Bvl3StreamEncryptor::~Bvl3StreamEncryptor() {
    dek_.cleanse();
    pending_.cleanse();
    OPENSSL_cleanse(base_iv_.data(), base_iv_.size());
}

//! Buffer incoming plaintext bytes, emitting full non-final 64 KiB frames only when more data arrives.
void Bvl3StreamEncryptor::write(const uint8_t* data, std::size_t len) {
    if (finalized_) throw std::runtime_error("vault_crypto: Bvl3StreamEncryptor already finalized");
    if (len == 0) return;

    std::size_t offset = 0;
    auto& pv = pending_.vec();
    while (offset < len) {
        // Only emit non-final frame once strictly MORE data arrives (or fills exact full chunk with more waiting)
        if (pv.size() == BVL3_MAX_CHUNK_PLAIN) {
            flush_frame(pv.data(), pv.size(), /*is_final=*/false);
            OPENSSL_cleanse(pv.data(), pv.size());
            pv.clear();
        }
        const std::size_t avail = BVL3_MAX_CHUNK_PLAIN - pv.size();
        const std::size_t take = std::min(avail, len - offset);
        pv.insert(pv.end(), data + offset, data + offset + take);
        offset += take;
    }
}

//! Emit the authenticated final BVL3 frame (tagged `is_final=true`), cleanse pending state, and flush.
std::size_t Bvl3StreamEncryptor::finalize() {
    if (finalized_) return total_written_;
    finalized_ = true;

    auto& pv = pending_.vec();
    flush_frame(pv.data(), pv.size(), /*is_final=*/true);
    pending_.cleanse();
    pv.clear();
    out_.flush();
    if (!out_) throw std::runtime_error("vault_crypto: BVL3 stream flush failed");
    return total_written_;
}

/*!
 * @brief Pad, encrypt, authenticate, and write one fixed-size 64 KiB BVL3 frame.
 * @param chunk_data Plaintext bytes for this frame (`chunk_len <= BVL3_MAX_CHUNK_PLAIN`).
 * @param chunk_len  Valid plaintext byte count encoded in the frame's 4-byte big-endian prefix.
 * @param is_final   Terminal-frame bit bound into GCM AAD to prevent silent truncation attacks.
 */
void Bvl3StreamEncryptor::flush_frame(const uint8_t* chunk_data, std::size_t chunk_len, bool is_final) {
    if (chunk_len > BVL3_MAX_CHUNK_PLAIN) {
        throw std::runtime_error("vault_crypto: BVL3 chunk exceeds max plaintext size");
    }

    SecretBuffer plain_frame(BVL3_FRAME_CT_BYTES);
    auto& pf = plain_frame.vec();
    put_u32_be(pf.data(), static_cast<uint32_t>(chunk_len));
    if (chunk_len > 0) {
        std::memcpy(pf.data() + 4, chunk_data, chunk_len);
    }
    const std::size_t pad_len = BVL3_FRAME_CT_BYTES - (4 + chunk_len);
    if (pad_len > 0 && RAND_bytes(pf.data() + 4 + chunk_len, static_cast<int>(pad_len)) != 1) {
        throw std::runtime_error("vault_crypto: RAND_bytes failed padding BVL3 terminal chunk");
    }

    const auto iv = derive_chunk_iv(base_iv_, chunk_index_);
    const auto aad = build_chunk_aad(blob_name_, chunk_index_, is_final);

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("vault_crypto: EVP_CIPHER_CTX_new failed");

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(IV_LEN), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, dek_.data(), iv.data()) != 1) {
        throw std::runtime_error("vault_crypto: BVL3 GCM init failed");
    }

    int aad_out = 0;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(), static_cast<int>(aad.size())) != 1) {
        throw std::runtime_error("vault_crypto: BVL3 GCM AAD failed");
    }

    int out_len = 0;
    if (EVP_EncryptUpdate(ctx.get(), frame_buf_.data(), &out_len,
                          pf.data(), static_cast<int>(pf.size())) != 1) {
        throw std::runtime_error("vault_crypto: BVL3 GCM update failed");
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), frame_buf_.data() + out_len, &final_len) != 1 ||
        static_cast<std::size_t>(out_len + final_len) != BVL3_FRAME_CT_BYTES) {
        throw std::runtime_error("vault_crypto: BVL3 GCM final failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(TAG_LEN),
                            frame_buf_.data() + BVL3_FRAME_CT_BYTES) != 1) {
        throw std::runtime_error("vault_crypto: BVL3 GCM GET_TAG failed");
    }

    out_.write(reinterpret_cast<const char*>(frame_buf_.data()), static_cast<std::streamsize>(frame_buf_.size()));
    if (!out_) throw std::runtime_error("vault_crypto: failed writing BVL3 frame");

    chunk_index_ += 1;
    total_written_ += frame_buf_.size();
}

//! Construct a `std::streambuf` adapter forwarding `std::ostream` writes into `Bvl3StreamEncryptor`.
Bvl3EncryptingStreamBuf::Bvl3EncryptingStreamBuf(std::ostream& out, const SecretKey& dek, std::string_view blob_name)
    : encryptor_(out, dek, blob_name) {}

//! Finalize the underlying `Bvl3StreamEncryptor` and return total encrypted container bytes written.
std::size_t Bvl3EncryptingStreamBuf::finalize() {
    return encryptor_.finalize();
}

//! Forward single-character stream writes to `Bvl3StreamEncryptor::write`.
Bvl3EncryptingStreamBuf::int_type Bvl3EncryptingStreamBuf::overflow(int_type ch) {
    if (traits_type::eq_int_type(ch, traits_type::eof())) {
        return traits_type::not_eof(ch);
    }
    const uint8_t byte = static_cast<uint8_t>(traits_type::to_char_type(ch));
    encryptor_.write(&byte, 1);
    return ch;
}

//! Forward bulk stream writes directly to `Bvl3StreamEncryptor::write`.
std::streamsize Bvl3EncryptingStreamBuf::xsputn(const char* s, std::streamsize count) {
    if (count > 0) {
        encryptor_.write(reinterpret_cast<const uint8_t*>(s), static_cast<std::size_t>(count));
    }
    return count;
}

//! Stream-encrypt `in` to `out` in `BVL3` 64 KiB authenticated frames and return total bytes written.
std::size_t encrypt_stream_bvl3(std::istream& in, std::ostream& out,
                                const SecretKey& dek, std::string_view blob_name) {
    Bvl3StreamEncryptor enc(out, dek, blob_name);
    SecretBuffer io_buf(BVL3_MAX_CHUNK_PLAIN);
    while (in) {
        in.read(reinterpret_cast<char*>(io_buf.vec().data()),
                static_cast<std::streamsize>(io_buf.vec().size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            enc.write(io_buf.vec().data(), static_cast<std::size_t>(got));
        }
    }
    return enc.finalize();
}

/*!
 * @brief Stream-decrypt and authenticate every 64 KiB frame of a `BVL3` container.
 * @param in        Input stream positioned at the BVL3 header.
 * @param total_len Exact container byte length (must be `32 + N * 65536` with `N >= 1`).
 * @param dek       256-bit data-encryption key.
 * @param blob_name Blob identifier verified against each frame's GCM AAD.
 * @param on_chunk  Callback invoked with each authenticated plaintext chunk (cleansed immediately after).
 * @throws std::runtime_error on framing alignment, header, GCM auth, or chunk-length errors.
 */
void decrypt_stream_bvl3(std::istream& in, std::size_t total_len,
                         const SecretKey& dek, std::string_view blob_name,
                         const std::function<void(std::string_view)>& on_chunk) {
    if (total_len < BVL3_HEADER_LEN + BVL3_FRAME_BYTES ||
        ((total_len - BVL3_HEADER_LEN) % BVL3_FRAME_BYTES) != 0) {
        throw std::runtime_error("vault_crypto: truncated or non-aligned BVL3 container");
    }

    std::array<uint8_t, BVL3_HEADER_LEN> hdr{};
    in.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
    if (in.gcount() != static_cast<std::streamsize>(hdr.size()) ||
        std::memcmp(hdr.data(), MAGIC_BVL3.data(), MAGIC_BVL3.size()) != 0) {
        throw std::runtime_error("vault_crypto: invalid BVL3 header");
    }

    std::array<uint8_t, IV_LEN> base_iv{};
    std::memcpy(base_iv.data(), hdr.data() + 4, IV_LEN);
    const uint32_t frame_sz = get_u32_be(hdr.data() + 16);
    if (frame_sz != BVL3_FRAME_BYTES) {
        throw std::runtime_error("vault_crypto: unsupported BVL3 frame size");
    }

    const std::size_t num_frames = (total_len - BVL3_HEADER_LEN) / BVL3_FRAME_BYTES;
    std::vector<uint8_t> frame(BVL3_FRAME_BYTES);
    SecretBuffer plain_frame(BVL3_FRAME_CT_BYTES);

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    for (std::size_t i = 0; i < num_frames; ++i) {
        const bool is_final = (i + 1 == num_frames);
        in.read(reinterpret_cast<char*>(frame.data()), static_cast<std::streamsize>(BVL3_FRAME_BYTES));
        if (in.gcount() != static_cast<std::streamsize>(BVL3_FRAME_BYTES)) {
            throw std::runtime_error("vault_crypto: unexpected EOF reading BVL3 frame");
        }

        const auto iv = derive_chunk_iv(base_iv, static_cast<uint64_t>(i));
        const auto aad = build_chunk_aad(blob_name, static_cast<uint64_t>(i), is_final);

        CipherCtx ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
        if (!ctx) throw std::runtime_error("vault_crypto: EVP_CIPHER_CTX_new failed");

        if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(IV_LEN), nullptr) != 1 ||
            EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, dek.data(), iv.data()) != 1) {
            throw std::runtime_error("vault_crypto: BVL3 GCM decrypt init failed");
        }

        int aad_out = 0;
        if (!aad.empty() &&
            EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(), static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("vault_crypto: BVL3 GCM AAD update failed");
        }

        int out_len = 0;
        if (EVP_DecryptUpdate(ctx.get(), plain_frame.vec().data(), &out_len,
                              frame.data(), static_cast<int>(BVL3_FRAME_CT_BYTES)) != 1) {
            throw std::runtime_error("vault_crypto: BVL3 GCM decrypt update failed");
        }

        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(TAG_LEN),
                                frame.data() + BVL3_FRAME_CT_BYTES) != 1) {
            throw std::runtime_error("vault_crypto: BVL3 failed setting GCM tag");
        }

        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx.get(), plain_frame.vec().data() + out_len, &final_len) != 1 ||
            static_cast<std::size_t>(out_len + final_len) != BVL3_FRAME_CT_BYTES) {
            throw std::runtime_error("vault_crypto: BVL3 GCM authentication failed (tampered/reordered/wrong key)");
        }

        const uint32_t chunk_len = get_u32_be(plain_frame.vec().data());
        if (chunk_len > BVL3_MAX_CHUNK_PLAIN) {
            throw std::runtime_error("vault_crypto: corrupted BVL3 chunk length");
        }
        if (chunk_len > 0) {
            on_chunk(std::string_view(
                reinterpret_cast<const char*>(plain_frame.vec().data() + 4),
                chunk_len));
        }
        plain_frame.cleanse();
    }
    OPENSSL_cleanse(base_iv.data(), base_iv.size());
}

//! Auto-detect `BVL3` vs legacy `BVL2` magic bytes and stream-decrypt into `on_chunk`.
void decrypt_stream_auto(std::istream& in, std::size_t total_len,
                         const SecretKey& dek, std::string_view blob_name,
                         const std::function<void(std::string_view)>& on_chunk) {
    if (total_len < 4) {
        throw std::runtime_error("vault_crypto: truncated encrypted envelope");
    }
    std::array<char, 4> magic{};
    const auto start_pos = in.tellg();
    in.read(magic.data(), 4);
    if (in.gcount() != 4) {
        throw std::runtime_error("vault_crypto: failed reading magic bytes");
    }
    in.clear();
    in.seekg(start_pos);

    if (std::memcmp(magic.data(), MAGIC_BVL3.data(), 4) == 0) {
        decrypt_stream_bvl3(in, total_len, dek, blob_name, on_chunk);
        return;
    }

    if (std::memcmp(magic.data(), MAGIC.data(), 4) == 0) {
        std::vector<uint8_t> raw(total_len);
        in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(total_len));
        if (static_cast<std::size_t>(in.gcount()) != total_len) {
            throw std::runtime_error("vault_crypto: truncated BVL2 stream");
        }
        SecretBuffer dec = decrypt_envelope(raw.data(), raw.size(), dek, /*unpad_traffic=*/true, blob_name);
        if (!dec.vec().empty()) {
            on_chunk(std::string_view(
                reinterpret_cast<const char*>(dec.vec().data()), dec.vec().size()));
        }
        return;
    }

    throw std::runtime_error("vault_crypto: unrecognized envelope magic (expected BVL3 or BVL2)");
}

//! Stream-decrypt a `BVL2`/`BVL3` container atomically into a 0600 file (cleaning up on auth failure).
void decrypt_stream_to_file_atomic(std::istream& in, std::size_t total_len,
                                   const SecretKey& dek, std::string_view blob_name,
                                   const std::filesystem::path& output_path) {
#ifndef _WIN32
    detail::decrypt_stream_to_file_atomic_posix(
        in, total_len, dek, blob_name, output_path, detail::default_posix_file_ops());
#else
    write_secret_file_0600_stream_win32(
        output_path,
        "decrypt_stream_to_file_atomic",
        [&](const std::function<void(std::string_view)>& write_chunk) {
            decrypt_stream_auto(in, total_len, dek, blob_name, write_chunk);
        });
#endif
}

//
// 2-of-3 XOR Erasure Coding & Raw File Helpers
//

/*!
 * @brief Split an encrypted blob into two equal data halves plus a third XOR parity shard.
 * @param blob Encrypted ciphertext bytes.
 * @return Array `{shard0, shard1, shard2}` where `shard2[i] = shard0[i] ^ shard1[i]`.
 */
std::array<std::vector<uint8_t>, 3> erasure_split_2of3(const std::vector<uint8_t>& blob) {
    const std::size_t half = (blob.size() + 1) / 2;
    std::array<std::vector<uint8_t>, 3> shards;
    shards[0].assign(half, 0);
    shards[1].assign(half, 0);
    shards[2].assign(half, 0);

    const std::size_t first_copy = std::min(half, blob.size());
    std::memcpy(shards[0].data(), blob.data(), first_copy);
    if (blob.size() > half) {
        std::memcpy(shards[1].data(), blob.data() + half, blob.size() - half);
    }
    for (std::size_t i = 0; i < half; ++i) {
        shards[2][i] = static_cast<uint8_t>(shards[0][i] ^ shards[1][i]);
    }
    return shards;
}

/*!
 * @brief Reconstruct the original encrypted blob from any 2 of the 3 erasure shards.
 * @param s0            First data half (empty if unavailable).
 * @param s1            Second data half (empty if unavailable).
 * @param s2            XOR parity shard (empty if unavailable).
 * @param original_size Exact original byte length before half-padding.
 * @return Reconstructed ciphertext buffer of length `original_size`.
 * @throws std::runtime_error if fewer than 2 shards are provided or shard sizes mismatch.
 */
std::vector<uint8_t> erasure_reconstruct_2of3(const std::vector<uint8_t>& s0,
                                              const std::vector<uint8_t>& s1,
                                              const std::vector<uint8_t>& s2,
                                              std::size_t original_size) {
    const std::size_t half = (original_size + 1) / 2;
    std::vector<uint8_t> rec0(half), rec1(half);

    if (!s0.empty() && !s1.empty()) {
        if (s0.size() != half || s1.size() != half) {
            throw std::runtime_error("vault_crypto: shard size mismatch");
        }
        rec0 = s0;
        rec1 = s1;
    } else if (!s0.empty() && !s2.empty()) {
        if (s0.size() != half || s2.size() != half) {
            throw std::runtime_error("vault_crypto: shard size mismatch");
        }
        rec0 = s0;
        for (std::size_t i = 0; i < half; ++i) rec1[i] = static_cast<uint8_t>(s0[i] ^ s2[i]);
    } else if (!s1.empty() && !s2.empty()) {
        if (s1.size() != half || s2.size() != half) {
            throw std::runtime_error("vault_crypto: shard size mismatch");
        }
        rec1 = s1;
        for (std::size_t i = 0; i < half; ++i) rec0[i] = static_cast<uint8_t>(s1[i] ^ s2[i]);
    } else {
        throw std::runtime_error("vault_crypto: need at least 2 of 3 erasure shards to reconstruct");
    }

    std::vector<uint8_t> out;
    out.reserve(original_size);
    out.insert(out.end(), rec0.begin(), rec0.end());
    out.insert(out.end(), rec1.begin(), rec1.end());
    out.resize(original_size);
    return out;
}

//! Write a raw byte vector to a binary file, truncating any existing contents.
void write_bytes_to_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("vault_crypto: cannot open output file " + path);
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    if (!out) throw std::runtime_error("vault_crypto: write failed for " + path);
}

//! Read an entire binary file into a `std::vector<uint8_t>`.
std::vector<uint8_t> read_bytes_from_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("vault_crypto: cannot open input file " + path);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

} // namespace vault_crypto
