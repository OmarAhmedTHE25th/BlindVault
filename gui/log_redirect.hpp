/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: gui/log_redirect.hpp
    Purpose: Thread-safe std::streambuf tee that mirrors stdout/stderr lines to the GUI log
             while preserving output to the original terminal buffer.
*/

#pragma once
#include <functional>
#include <iostream>
#include <mutex>
#include <streambuf>
#include <string>

/*!
 * @brief Thread-safe stream buffer interceptor that forwards completed lines to a callback.
 *
 * Installs itself behind an existing `std::ostream` (such as `std::cout` or `std::cerr`),
 * passes every character through to the original `std::streambuf`, and invokes `on_line`
 * whenever a line terminator (`\n` or `\r`) is encountered. Restores the original buffer
 * automatically on destruction.
 */
class LineForwardBuf : public std::streambuf {
public:
    /*!
     * @brief Attaches this forwarding buffer to @p stream.
     * @param stream  Target output stream to intercept (must outlive this object).
     * @param on_line Callback invoked for each completed, non-empty log line.
     */
    LineForwardBuf(std::ostream& stream, std::function<void(const std::string&)> on_line)
        : stream_(stream), old_(stream.rdbuf(this)), on_line_(std::move(on_line)) {}

    //! Restores the original stream buffer on destruction.
    ~LineForwardBuf() override { stream_.rdbuf(old_); }

protected:
    /*!
     * @brief Receives a single character from the stream, tees it to the original buffer,
     *        and flushes completed lines to `on_line_`.
     * @param ch Character trait value (or EOF).
     * @return The written character, or `not_eof(ch)` on EOF.
     * @note Serialized by `mutex_` so worker threads (Asio I/O, CPU pool) can log safely.
     */
    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        std::lock_guard<std::mutex> lock(mutex_);
        old_->sputc(traits_type::to_char_type(ch));
        if (ch == '\n' || ch == '\r') {
            // Skip live terminal progress bars ("Progress: [=====   ]") to avoid spamming the GUI log
            if (!line_.empty() && line_.find("Progress: [") == std::string::npos) on_line_(line_);
            line_.clear();
        } else {
            line_.push_back(traits_type::to_char_type(ch));
        }
        return ch;
    }

    //! Flushes the underlying original stream buffer.
    int sync() override { return old_->pubsync(); }

private:
    std::ostream& stream_;                             //!< Intercepted output stream reference
    std::streambuf* old_;                              //!< Original stream buffer restored on destruction
    std::function<void(const std::string&)> on_line_;  //!< Callback invoked per completed log line
    std::string line_;                                 //!< Partial line accumulator guarded by mutex_
    std::mutex mutex_;                                 //!< Serializes concurrent writes from background threads
};