#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "ss2022.hpp"
#include "ss_socket.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>

namespace kerlico::ss_detail {

inline constexpr size_t kClassicMaxChunk = 0x3FFF;
inline constexpr size_t kAeadTagLen = 16;
inline constexpr size_t kSealedLenSize = 2 + kAeadTagLen;
inline constexpr size_t kMaxResponseOverhead = 32 + (1 + 8 + 32 + 2 + kAeadTagLen) + kAeadTagLen;
// Pack multiple chunks (especially Classic 16,383 B frames and 1B/4B 64 KiB remainders)
// into a single `write_all` batch on non-adopted streams.
inline constexpr size_t kCoalescedTxBufCap = 128 * 1024 + 512;

// SIP022 uses all 16 length bits. Only classic AEAD reserves the top two.
inline size_t max_chunk(const ss2022::Method& method) noexcept {
    return method.is_classic() ? kClassicMaxChunk : 0xFFFF;
}

// Room for a full frame, including the salt and first response header.
struct WireRxBuffer {
    AlignedRawBuf buf;
    size_t pos{0};
    size_t len{0};
    size_t pending_plain{0};

    explicit WireRxBuffer(const ss2022::Method& method)
        : buf(method.is_classic() ? 64 * 1024 : max_chunk(method) + kMaxResponseOverhead) {}

    const uint8_t* data() const noexcept { return buf.data() + pos; }
    size_t avail() const noexcept { return len - pos; }

    void seed(const uint8_t* src, size_t n) {
        if (src == nullptr || n == 0) return;
        buf.ensure_capacity(n);
        std::memcpy(buf.data(), src, n);
        pos = 0;
        len = n;
    }

    void consume(size_t n) noexcept {
        pos += n;
        if (pos == len) {
            pos = 0;
            len = 0;
        }
    }

    // A short read pins the authenticated plaintext and its trailing tag in
    // the wire slab. Drain it before any further receive or compaction.
    size_t drain(uint8_t* dst, size_t capacity) noexcept {
        const size_t n = std::min(pending_plain, capacity);
        std::memcpy(dst, data(), n);
        pending_plain -= n;
        consume(n + (pending_plain == 0 ? kAeadTagLen : 0));
        return n;
    }

    size_t open_payload(const ss2022::AeadCipher& cipher, uint64_t counter, size_t length,
                        uint8_t* dst, size_t capacity) {
        const size_t sealed = length + kAeadTagLen;
        uint8_t* out = capacity >= length ? dst : buf.data() + pos;
        if (!cipher.open_to(counter, data(), sealed, nullptr, 0, out)) return 0;
        if (capacity >= length) {
            consume(sealed);
            return length;
        }
        pending_plain = length;
        return drain(dst, capacity);
    }

    // Append in place unless this frame would straddle the end of the slab.
    void prepare(size_t need) {
        if (need <= buf.capacity() - pos) return;
        len -= pos;
        if (len > 0) std::memmove(buf.data(), buf.data() + pos, len);
        pos = 0;
        buf.ensure_capacity(need, len);
    }

    bool ensure_until(int fd, size_t need, std::chrono::steady_clock::time_point deadline,
                      bool& clean_eof, bool& timed_out) {
        clean_eof = false;
        timed_out = false;
        if (avail() >= need) return true;
        prepare(need);

        while (avail() < need) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                timed_out = true;
                return false;
            }
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfd{fd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (pr == 0) {
                timed_out = true;
                return false;
            }
            ssize_t n = ::recv(fd, buf.data() + len, buf.capacity() - len, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    timed_out = true;
                    return false;
                }
                return false;
            }
            if (n == 0) {
                clean_eof = (avail() == 0);
                return false;
            }
            len += static_cast<size_t>(n);
        }
        return true;
    }

    bool ensure(int fd, size_t need, bool& clean_eof,
                std::atomic<int64_t>* last_io_sec = nullptr,
                int64_t idle_timeout_sec = 0) {
        clean_eof = false;
        if (avail() >= need) return true;
        prepare(need);

        while (avail() < need) {
            ssize_t n = ::recv(fd, buf.data() + len, buf.capacity() - len, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if ((errno == EAGAIN || errno == EWOULDBLOCK) && last_io_sec != nullptr &&
                    idle_timeout_sec > 0 &&
                    (steady_sec_now() - last_io_sec->load(std::memory_order_relaxed) <
                     idle_timeout_sec)) {
                    continue;
                }
                return false;
            }
            if (n == 0) {
                clean_eof = (avail() == 0);
                return false;
            }
            if (last_io_sec != nullptr) {
                last_io_sec->store(steady_sec_now(), std::memory_order_relaxed);
            }
            len += static_cast<size_t>(n);
        }
        return true;
    }
};

}  // namespace kerlico::ss_detail
