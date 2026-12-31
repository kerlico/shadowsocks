#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <sys/socket.h>
#include <utility>

namespace kerlico::ss_detail {

// The receiver publishes an authenticated peer update to the reply shard.
// IPv4 fits in one atomic word. Other addresses use the locked fallback.
class CompactPeerAddr {
public:
    void store(const sockaddr_storage& ss, socklen_t len) noexcept {
        if (ss.ss_family == AF_INET && len >= sizeof(sockaddr_in)) {
            const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
            uint32_t addr_bits = 0;
            uint16_t port_bits = 0;
            std::memcpy(&addr_bits, &s4->sin_addr, 4);
            std::memcpy(&port_bits, &s4->sin_port, 2);
            const uint64_t packed =
                (uint64_t(addr_bits) << 32) | (uint64_t(port_bits) << 16) | uint64_t(AF_INET);
            if (v4_packed_.load(std::memory_order_relaxed) != packed) [[unlikely]] {
                v4_packed_.store(packed, std::memory_order_release);
            }
            return;
        }
        std::lock_guard<std::mutex> lock(mu_);
        fallback_ss_ = ss;
        fallback_len_ = len;
        v4_packed_.store(kFallbackSentinel, std::memory_order_release);
    }

    bool load(sockaddr_storage& out, socklen_t& len_out) const noexcept {
        const uint64_t p = v4_packed_.load(std::memory_order_acquire);
        if (p == 0) return false;
        if (p != kFallbackSentinel) {
            auto* s4 = reinterpret_cast<sockaddr_in*>(&out);
            std::memset(s4, 0, sizeof(sockaddr_in));
            s4->sin_family = AF_INET;
            const uint16_t port_bits = static_cast<uint16_t>((p >> 16) & 0xFFFFu);
            const uint32_t addr_bits = static_cast<uint32_t>(p >> 32);
            std::memcpy(&s4->sin_port, &port_bits, 2);
            std::memcpy(&s4->sin_addr, &addr_bits, 4);
            len_out = sizeof(sockaddr_in);
            return true;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (fallback_len_ == 0) return false;
        out = fallback_ss_;
        len_out = fallback_len_;
        return true;
    }

private:
    static constexpr uint64_t kFallbackSentinel = 0xFFFFULL;

    std::atomic<uint64_t> v4_packed_{0};
    mutable std::mutex mu_;
    sockaddr_storage fallback_ss_{};
    socklen_t fallback_len_{0};
};

// Keep the wire spelling of a target, including domain names that resemble
// IP literals. IPv4, IPv6 and domains up to 18 bytes fit inline.
struct UdpTargetWireKey {
    static constexpr size_t kInlineCap = 22;

    uint64_t hash{0};
    uint16_t len{0};
    union {
        uint8_t inline_bytes[kInlineCap];
        uint8_t* heap_ptr;
    } storage{};

    static uint64_t compute_hash(const uint8_t* p, size_t n) noexcept {
        uint64_t h = 0x9E3779B97F4A7C15ULL ^ (n * 0xBF58476D1CE4E5B9ULL);
        size_t i = 0;
        while (i + 8 <= n) {
            uint64_t w;
            std::memcpy(&w, p + i, 8);
            h ^= w;
            h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9ULL;
            i += 8;
        }
        uint64_t tail = 0;
        for (size_t k = i; k < n; ++k) {
            tail |= uint64_t(p[k]) << ((k - i) * 8);
        }
        h ^= tail;
        h = (h ^ (h >> 27)) * 0x94D049BB133111EBULL;
        return h ^ (h >> 31);
    }

    UdpTargetWireKey() noexcept = default;

    UdpTargetWireKey(const uint8_t* p, size_t n, uint64_t prehash) : hash(prehash),
                                                                     len(static_cast<uint16_t>(n)) {
        if (n <= kInlineCap) {
            if (n > 0) std::memcpy(storage.inline_bytes, p, n);
        } else {
            storage.heap_ptr = new uint8_t[n];
            std::memcpy(storage.heap_ptr, p, n);
        }
    }

    UdpTargetWireKey(const uint8_t* p, size_t n) : UdpTargetWireKey(p, n, compute_hash(p, n)) {}

    ~UdpTargetWireKey() noexcept { release(); }

    UdpTargetWireKey(const UdpTargetWireKey& o) : hash(o.hash), len(o.len) {
        if (len <= kInlineCap) {
            std::memcpy(storage.inline_bytes, o.storage.inline_bytes, len);
        } else {
            storage.heap_ptr = new uint8_t[len];
            std::memcpy(storage.heap_ptr, o.storage.heap_ptr, len);
        }
    }

    UdpTargetWireKey& operator=(const UdpTargetWireKey& o) {
        if (this != &o) {
            release();
            hash = o.hash;
            len = o.len;
            if (len <= kInlineCap) {
                std::memcpy(storage.inline_bytes, o.storage.inline_bytes, len);
            } else {
                storage.heap_ptr = new uint8_t[len];
                std::memcpy(storage.heap_ptr, o.storage.heap_ptr, len);
            }
        }
        return *this;
    }

    UdpTargetWireKey(UdpTargetWireKey&& o) noexcept : hash(o.hash), len(o.len) {
        if (len <= kInlineCap) {
            std::memcpy(storage.inline_bytes, o.storage.inline_bytes, len);
        } else {
            storage.heap_ptr = o.storage.heap_ptr;
            o.storage.heap_ptr = nullptr;
            o.len = 0;
        }
    }

    UdpTargetWireKey& operator=(UdpTargetWireKey&& o) noexcept {
        if (this != &o) {
            release();
            hash = o.hash;
            len = o.len;
            if (len <= kInlineCap) {
                std::memcpy(storage.inline_bytes, o.storage.inline_bytes, len);
            } else {
                storage.heap_ptr = o.storage.heap_ptr;
                o.storage.heap_ptr = nullptr;
                o.len = 0;
            }
        }
        return *this;
    }

    const uint8_t* data() const noexcept {
        return len <= kInlineCap ? storage.inline_bytes : storage.heap_ptr;
    }

    bool equals_raw(const uint8_t* p, size_t n, uint64_t h) const noexcept {
        return hash == h && len == n && (n == 0 || std::memcmp(data(), p, n) == 0);
    }

    bool operator==(const UdpTargetWireKey& o) const noexcept {
        return hash == o.hash && len == o.len &&
               (len == 0 || std::memcmp(data(), o.data(), len) == 0);
    }

private:
    void release() noexcept {
        if (len > kInlineCap && storage.heap_ptr != nullptr) {
            delete[] storage.heap_ptr;
            storage.heap_ptr = nullptr;
        }
        len = 0;
    }
};

struct UdpTargetWireKeyHash {
    size_t operator()(const UdpTargetWireKey& k) const noexcept {
        return static_cast<size_t>(k.hash);
    }
};

}  // namespace kerlico::ss_detail
