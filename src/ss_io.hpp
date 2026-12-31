#pragma once

/// Zero-relocation event-driven TCP & UDP relay reactor and lock-free data-plane
/// helpers for Shadowsocks (SIP022 & Classic SIP004 AEAD).

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "ss2022.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define KERLICO_SS_USE_KQUEUE 1
#include <sys/event.h>
#elif defined(__linux__)
#define KERLICO_SS_USE_KQUEUE 0
#include <sys/epoll.h>
#else
#error "Unsupported platform for SsRelayPoller"
#endif

namespace kerlico::ss_detail {

inline int io_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

inline int64_t steady_sec_now() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline uint64_t wall_sec_now() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

inline bool set_nonblocking_no_timeouts(int fd, bool is_tcp) noexcept {
    if (fd < 0) return false;
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    if (is_tcp) {
        set_tcp_socket_timeouts(fd, 0, 0);
    } else {
        struct timeval zero_tv{};
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
        (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &zero_tv, sizeof(zero_tv));
    }
    return true;
}

// Retains `TrafficCounters` ownership while caching raw atomic pointers so
// hot-path byte accounting executes 3 relaxed `fetch_add` instructions.
struct FastTrafficCounters {
    TrafficCounters keepalive;
    std::atomic<uint64_t>* up[4]{nullptr, nullptr, nullptr, nullptr};
    std::atomic<uint64_t>* down[4]{nullptr, nullptr, nullptr, nullptr};
    uint8_t up_cnt{0};
    uint8_t down_cnt{0};

    FastTrafficCounters() = default;
    explicit FastTrafficCounters(const TrafficCounters& c) : keepalive(c) {
        for (int i = 0; i < 3; ++i) {
            if (keepalive.uplink[i]) up[up_cnt++] = keepalive.uplink[i].get();
            if (keepalive.downlink[i]) down[down_cnt++] = keepalive.downlink[i].get();
        }
        if (keepalive.endpoint_uplink) up[up_cnt++] = keepalive.endpoint_uplink.get();
        if (keepalive.endpoint_downlink) down[down_cnt++] = keepalive.endpoint_downlink.get();
    }

    void add_up(size_t n) const noexcept {
        if (n == 0) return;
        for (uint8_t i = 0; i < up_cnt; ++i) {
            up[i]->fetch_add(n, std::memory_order_relaxed);
        }
    }

    void add_down(size_t n) const noexcept {
        if (n == 0) return;
        for (uint8_t i = 0; i < down_cnt; ++i) {
            down[i]->fetch_add(n, std::memory_order_relaxed);
        }
    }
};

// Lock-free atomic IPv4 fast path + mutex-guarded IPv6 fallback for UDP client peer roaming.
// Steady-state IPv4 uplink performs a single relaxed read (zero cache-line writes when unchanged);
// steady-state IPv4 downlink performs a single acquire read (zero mutex locks, 100% TSan-clean).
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

// 32-byte compact binary target key storing wire `SOCKS5_ADDR` inline up to 22 bytes
// (covers 100% of IPv4 7B, IPv6 19B, and domains <= 18 chars with zero heap allocations).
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

// Shared descriptor lifetime guard between `serve_udp` inline uplink sends and
// `SsRelayReactor` downlink retirement. `fd_mu` is uncontended in steady state
// because reactor downlink reads its own private copy of `target_fd` and only
// calls `detach_fd_for_close()` once when retiring the target.
struct UdpAdoptedChannel {
    std::mutex fd_mu;
    int target_fd{-1};
    std::atomic<bool> active{true};
    std::atomic<int> shard_idx{-1};
    std::atomic<int64_t> last_activity_sec{0};
    FastTrafficCounters counters;

    UdpAdoptedChannel(int fd, const TrafficCounters& c, int64_t now_sec)
        : target_fd(fd), active(true), last_activity_sec(now_sec), counters(c) {}

    bool send_uplink(const uint8_t* data, size_t len, int64_t now_sec) noexcept {
        if (!active.load(std::memory_order_acquire)) return false;
        std::lock_guard<std::mutex> lock(fd_mu);
        if (target_fd < 0) return false;
        uint8_t dummy = 0;
        const void* ptr = (len > 0 && data != nullptr) ? static_cast<const void*>(data)
                                                       : static_cast<const void*>(&dummy);
        for (;;) {
            const ssize_t n = ::send(target_fd, ptr, len, io_send_flags());
            if (n >= 0) {
                counters.add_up(static_cast<size_t>(n));
                last_activity_sec.store(now_sec, std::memory_order_relaxed);
                return true;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EMSGSIZE ||
                errno == ENOBUFS) {
                return true;
            }
            return false;
        }
    }

    int detach_fd_for_close() noexcept {
        active.store(false, std::memory_order_release);
        std::lock_guard<std::mutex> lock(fd_mu);
        const int fd = target_fd;
        target_fd = -1;
        return fd;
    }
};

// ------------------------ Cross-Platform Poller -----------------------------

enum PollMask : uint8_t {
    kEvNone = 0,
    kEvRead = 1u << 0,
    kEvWrite = 1u << 1,
    kEvErr = 1u << 2,
};

struct PollReady {
    uintptr_t token{0};
    int64_t avail_bytes{-1};
    uint8_t revents{0};
};

class SsRelayPoller {
public:
    SsRelayPoller() noexcept = default;
    ~SsRelayPoller() noexcept { close(); }

    SsRelayPoller(const SsRelayPoller&) = delete;
    SsRelayPoller& operator=(const SsRelayPoller&) = delete;

    bool open() noexcept {
        if (fd_ >= 0) return true;
#if KERLICO_SS_USE_KQUEUE
        fd_ = ::kqueue();
        if (fd_ >= 0) (void)::fcntl(fd_, F_SETFD, FD_CLOEXEC);
#else
        fd_ = ::epoll_create1(EPOLL_CLOEXEC);
#endif
        return fd_ >= 0;
    }

    void close() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool update(int sock_fd, uint8_t& cur_mask, uint8_t new_mask, uintptr_t token) noexcept {
        if (fd_ < 0 || sock_fd < 0) return false;
        if (cur_mask == new_mask) return true;
#if KERLICO_SS_USE_KQUEUE
        const uint8_t diff = static_cast<uint8_t>(cur_mask ^ new_mask);
        struct kevent changes[2];
        int nchanges = 0;
        if (diff & kEvRead) {
            const uint16_t act = (new_mask & kEvRead) ? EV_ADD : EV_DELETE;
            EV_SET(&changes[nchanges++], sock_fd, EVFILT_READ, act, 0, 0,
                   reinterpret_cast<void*>(token));
        }
        if (diff & kEvWrite) {
            const uint16_t act = (new_mask & kEvWrite) ? EV_ADD : EV_DELETE;
            EV_SET(&changes[nchanges++], sock_fd, EVFILT_WRITE, act, 0, 0,
                   reinterpret_cast<void*>(token));
        }
        if (nchanges > 0 && ::kevent(fd_, changes, nchanges, nullptr, 0, nullptr) < 0) {
            if (errno != ENOENT) return false;
        }
#else
        epoll_event ev{};
        ev.data.u64 = static_cast<uint64_t>(token);
        if (new_mask & kEvRead) ev.events |= EPOLLIN | EPOLLRDHUP;
        if (new_mask & kEvWrite) ev.events |= EPOLLOUT;
        int op = EPOLL_CTL_MOD;
        if (cur_mask == 0 && new_mask != 0) op = EPOLL_CTL_ADD;
        else if (new_mask == 0) op = EPOLL_CTL_DEL;
        if (::epoll_ctl(fd_, op, sock_fd, op == EPOLL_CTL_DEL ? nullptr : &ev) < 0) {
            if (op == EPOLL_CTL_MOD && errno == ENOENT) {
                if (::epoll_ctl(fd_, EPOLL_CTL_ADD, sock_fd, &ev) < 0) return false;
            } else if (op != EPOLL_CTL_DEL || (errno != ENOENT && errno != EBADF)) {
                return false;
            }
        }
#endif
        cur_mask = new_mask;
        return true;
    }

    void remove(int sock_fd, uint8_t& cur_mask) noexcept {
        if (cur_mask != 0) {
            (void)update(sock_fd, cur_mask, 0, 0);
            cur_mask = 0;
        }
    }

    int wait(PollReady* out, int max_events, int timeout_ms) noexcept {
        if (fd_ < 0 || max_events <= 0) return -1;
#if KERLICO_SS_USE_KQUEUE
        constexpr int kCap = 128;
        struct kevent evs[kCap];
        const int ask = std::min(max_events, kCap);
        struct timespec ts{};
        const struct timespec* tsp = nullptr;
        if (timeout_ms >= 0) {
            ts.tv_sec = timeout_ms / 1000;
            ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1'000'000L;
            tsp = &ts;
        }
        int n = 0;
        do {
            n = ::kevent(fd_, nullptr, 0, evs, ask, tsp);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return n;
        for (int i = 0; i < n; ++i) {
            uint8_t mask = 0;
            int64_t avail = -1;
            if (evs[i].filter == EVFILT_READ) {
                mask |= kEvRead;
                avail = static_cast<int64_t>(evs[i].data);
            }
            if (evs[i].filter == EVFILT_WRITE) mask |= kEvWrite;
            if (evs[i].flags & EV_ERROR) mask |= kEvErr;
            out[i] = PollReady{reinterpret_cast<uintptr_t>(evs[i].udata), avail, mask};
        }
        return n;
#else
        constexpr int kCap = 128;
        epoll_event evs[kCap];
        const int ask = std::min(max_events, kCap);
        int n = 0;
        do {
            n = ::epoll_wait(fd_, evs, ask, timeout_ms);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return n;
        for (int i = 0; i < n; ++i) {
            uint8_t mask = 0;
            if (evs[i].events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) mask |= kEvRead;
            if (evs[i].events & EPOLLOUT) mask |= kEvWrite;
            if (evs[i].events & EPOLLERR) mask |= kEvErr;
            out[i] = PollReady{static_cast<uintptr_t>(evs[i].data.u64), -1, mask};
        }
        return n;
#endif
    }

private:
    int fd_{-1};
};

// ------------------------ Event-Driven Relay Reactor ------------------------

struct TcpAdoptSpec {
    const void* owner{nullptr};
    int client_fd{-1};
    int target_fd{-1};
    ss2022::Method method{};
    std::vector<uint8_t> key;
    std::vector<uint8_t> request_salt;
    std::vector<uint8_t> reply_salt;
    uint64_t up_counter{2};
    std::vector<uint8_t> pending_target_tx;
    std::vector<uint8_t> seeded_wire_rx;
    TrafficCounters counters;
    int idle_timeout_sec{300};
};

struct UdpAdoptSpec {
    const void* owner{nullptr};
    int udp_fd{-1};
    ss2022::Method method{};
    std::vector<uint8_t> user_key;
    std::shared_ptr<const ss2022::XChaChaCipher> xchacha;
    uint64_t client_session_id{0};
    uint64_t server_session_id{0};
    std::shared_ptr<std::atomic<uint64_t>> server_packet_id;
    std::shared_ptr<CompactPeerAddr> peer;
    uint8_t socks_addr[ss2022::MAX_ENCODED_SOCKS_ADDR_LEN]{};
    uint16_t socks_addr_len{0};
    std::shared_ptr<UdpAdoptedChannel> channel;
    int target_fd{-1};
    int idle_timeout_sec{300};
    std::function<void()> on_retire;
};

class SsRelayReactor {
public:
    static constexpr size_t kNumShards = 4;

    // Acquires a reference-counted reactor shared across all active `Ss2022Inbound`
    // instances; closes all kernel descriptors and joins worker threads when the
    // last inbound releases its reference.
    static std::shared_ptr<SsRelayReactor> acquire() {
        static std::mutex s_mu;
        static std::weak_ptr<SsRelayReactor> s_weak;
        std::lock_guard<std::mutex> lock(s_mu);
        if (auto existing = s_weak.lock()) return existing;
        auto fresh = std::shared_ptr<SsRelayReactor>(new SsRelayReactor());
        if (!fresh->start()) return nullptr;
        s_weak = fresh;
        return fresh;
    }

    ~SsRelayReactor() { stop_all(); }

    SsRelayReactor(const SsRelayReactor&) = delete;
    SsRelayReactor& operator=(const SsRelayReactor&) = delete;

    bool adopt_tcp(TcpAdoptSpec&& spec) {
        if (spec.client_fd < 0 || spec.target_fd < 0) return false;
        const size_t idx = next_shard_.fetch_add(1, std::memory_order_relaxed) & (kNumShards - 1);
        return shards_[idx].enqueue_tcp(std::move(spec));
    }

    bool adopt_udp(UdpAdoptSpec&& spec) {
        if (spec.target_fd < 0 || !spec.channel || spec.socks_addr_len == 0) return false;
        const size_t idx = next_shard_.fetch_add(1, std::memory_order_relaxed) & (kNumShards - 1);
        spec.channel->shard_idx.store(static_cast<int>(idx), std::memory_order_release);
        return shards_[idx].enqueue_udp(std::move(spec));
    }

    void retire_udp_channel(const std::shared_ptr<UdpAdoptedChannel>& chan) noexcept {
        if (!chan) return;
        chan->active.store(false, std::memory_order_release);
        const int idx = chan->shard_idx.load(std::memory_order_acquire);
        if (idx >= 0 && static_cast<size_t>(idx) < kNumShards) {
            shards_[static_cast<size_t>(idx)].retire_inactive_udp_async();
        }
    }

    // Synchronously closes and removes all TCP and UDP descriptors belonging to `owner`
    // across all shards before returning.
    void close_owner_sync(const void* owner) {
        if (owner == nullptr) return;
        for (size_t i = 0; i < kNumShards; ++i) {
            shards_[i].close_owner_sync(owner);
        }
    }

private:
    static constexpr size_t kSealedLenSize = 2 + 16;
    static constexpr size_t kAeadTagLen = 16;
    static constexpr size_t kClassicMaxChunk = 0x3FFF;
    static constexpr size_t kSip022MaxChunk = 0xFFFF;
    static constexpr size_t kTxHighWater = 256 * 1024;
    static constexpr size_t kTxLowWater = 64 * 1024;
    static constexpr uintptr_t kTagTcpClient = 0;
    static constexpr uintptr_t kTagTcpTarget = 1;
    static constexpr uintptr_t kTagUdpTarget = 2;
    static constexpr uintptr_t kWakeToken = 3;

    struct alignas(16) TcpFlow {
        const void* owner{nullptr};
        int client_fd{-1};
        int target_fd{-1};
        uint8_t client_mask{0};
        uint8_t target_mask{0};
        bool client_eof{false};
        bool target_eof{false};
        bool client_shut_wr{false};
        bool target_shut_wr{false};
        bool header_sent{false};
        bool retired{false};

        ss2022::Method method{};
        std::vector<uint8_t> request_salt;
        std::vector<uint8_t> reply_salt;
        ss2022::AeadCipher up;
        ss2022::AeadCipher down;
        uint64_t up_counter{2};
        uint64_t down_counter{0};
        uint32_t pending_chunk_len{0};

        AlignedRawBuf wire_rx;
        size_t rx_pos{0};
        size_t rx_len{0};

        ContiguousByteRing target_tx_ring;
        ContiguousByteRing client_tx_ring;

        FastTrafficCounters counters;
        int64_t last_activity_sec{0};
        int64_t idle_timeout_sec{300};
        size_t list_idx{0};

        TcpFlow(TcpAdoptSpec&& s, const uint8_t* up_subkey, const uint8_t* down_subkey,
                int64_t now_sec)
            : owner(s.owner),
              client_fd(s.client_fd),
              target_fd(s.target_fd),
              method(s.method),
              request_salt(std::move(s.request_salt)),
              reply_salt(std::move(s.reply_salt)),
              up(s.method.kind, up_subkey, s.method.key_size),
              down(s.method.kind, down_subkey, s.method.key_size),
              up_counter(s.up_counter),
              wire_rx(s.method.is_classic() ? 64 * 1024 : 128 * 1024),
              counters(s.counters),
              last_activity_sec(now_sec),
              idle_timeout_sec(std::max(1, s.idle_timeout_sec)) {
            if (!s.pending_target_tx.empty()) {
                target_tx_ring.append(s.pending_target_tx.data(), s.pending_target_tx.size());
            }
            if (!s.seeded_wire_rx.empty()) {
                wire_rx.ensure_capacity(std::max(wire_rx.capacity(), s.seeded_wire_rx.size()));
                std::memcpy(wire_rx.data(), s.seeded_wire_rx.data(), s.seeded_wire_rx.size());
                rx_pos = 0;
                rx_len = s.seeded_wire_rx.size();
            }
        }

        size_t rx_avail() const noexcept { return rx_len - rx_pos; }
        uint8_t* rx_data() noexcept { return wire_rx.data() + rx_pos; }
    };

    struct alignas(16) UdpFlow {
        const void* owner{nullptr};
        int udp_fd{-1};
        int target_fd{-1};
        uint8_t target_mask{0};
        bool retired{false};

        ss2022::Method method{};
        std::vector<uint8_t> user_key;
        std::shared_ptr<const ss2022::XChaChaCipher> xchacha;
        uint64_t client_session_id{0};
        uint64_t server_session_id{0};
        std::shared_ptr<std::atomic<uint64_t>> server_packet_id;
        std::shared_ptr<CompactPeerAddr> peer;
        uint8_t socks_addr[ss2022::MAX_ENCODED_SOCKS_ADDR_LEN]{};
        uint16_t socks_addr_len{0};
        std::shared_ptr<UdpAdoptedChannel> channel;
        int64_t idle_timeout_sec{300};
        std::function<void()> on_retire;
        size_t list_idx{0};

        explicit UdpFlow(UdpAdoptSpec&& s)
            : owner(s.owner),
              udp_fd(s.udp_fd),
              target_fd(s.target_fd),
              method(s.method),
              user_key(std::move(s.user_key)),
              xchacha(std::move(s.xchacha)),
              client_session_id(s.client_session_id),
              server_session_id(s.server_session_id),
              server_packet_id(std::move(s.server_packet_id)),
              peer(std::move(s.peer)),
              socks_addr_len(s.socks_addr_len),
              channel(std::move(s.channel)),
              idle_timeout_sec(std::max(1, s.idle_timeout_sec)),
              on_retire(std::move(s.on_retire)) {
            if (socks_addr_len > 0) {
                std::memcpy(socks_addr, s.socks_addr, socks_addr_len);
            }
        }
    };

    class alignas(64) Shard {
    public:
        Shard() = default;
        ~Shard() { stop(); }

        bool start() {
            if (!poller_.open()) return false;
#if defined(__linux__)
            if (::pipe2(wake_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
                poller_.close();
                return false;
            }
#else
            if (::pipe(wake_pipe_) != 0) {
                poller_.close();
                return false;
            }
            for (int fd : wake_pipe_) {
                (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
                const int fl = ::fcntl(fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            }
#endif
            if (!poller_.update(wake_pipe_[0], wake_mask_, kEvRead, kWakeToken)) {
                close_wake_pipe();
                poller_.close();
                return false;
            }
            io_slab_.ensure_capacity(72 * 1024);
            try {
                thread_ = CompactThread([this] { run(); });
            } catch (...) {
                poller_.remove(wake_pipe_[0], wake_mask_);
                close_wake_pipe();
                poller_.close();
                return false;
            }
            return true;
        }

        void stop() {
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                if (stopping_) {
                    // Already signaled; fall through to join if needed.
                } else {
                    stopping_ = true;
                    notify_wake_locked();
                }
            }
            if (thread_.joinable()) thread_.join();

            // Clean up any queued or active flows after the shard thread has exited.
            std::vector<TcpAdoptSpec> q_tcp;
            std::vector<UdpAdoptSpec> q_udp;
            std::vector<std::function<void()>> q_tasks;
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                q_tcp.swap(pending_tcp_);
                q_udp.swap(pending_udp_);
                q_tasks.swap(pending_tasks_);
            }
            for (auto& s : q_tcp) {
                if (s.client_fd >= 0) ::close(s.client_fd);
                if (s.target_fd >= 0) ::close(s.target_fd);
            }
            for (auto& s : q_udp) {
                if (s.channel) {
                    const int fd = s.channel->detach_fd_for_close();
                    if (fd >= 0) ::close(fd);
                } else if (s.target_fd >= 0) {
                    ::close(s.target_fd);
                }
                if (s.on_retire) s.on_retire();
            }
            for (auto& t : q_tasks) {
                if (t) t();
            }

            while (!tcp_flows_.empty()) {
                TcpFlow* f = tcp_flows_.back();
                tcp_flows_.pop_back();
                close_and_delete_tcp(f);
            }
            while (!udp_flows_.empty()) {
                UdpFlow* u = udp_flows_.back();
                udp_flows_.pop_back();
                close_and_delete_udp(u);
            }
            if (wake_pipe_[0] >= 0) poller_.remove(wake_pipe_[0], wake_mask_);
            close_wake_pipe();
            poller_.close();
        }

        bool enqueue_tcp(TcpAdoptSpec&& spec) {
            std::lock_guard<std::mutex> lock(queue_mu_);
            if (stopping_) return false;
            const bool need_wake = all_queues_empty_locked();
            pending_tcp_.push_back(std::move(spec));
            if (need_wake) notify_wake_locked();
            return true;
        }

        bool enqueue_udp(UdpAdoptSpec&& spec) {
            std::lock_guard<std::mutex> lock(queue_mu_);
            if (stopping_) return false;
            const bool need_wake = all_queues_empty_locked();
            pending_udp_.push_back(std::move(spec));
            if (need_wake) notify_wake_locked();
            return true;
        }

        void retire_inactive_udp_async() noexcept {
            std::lock_guard<std::mutex> lock(queue_mu_);
            if (stopping_ || pending_udp_sweep_) return;
            const bool need_wake = all_queues_empty_locked();
            pending_udp_sweep_ = true;
            if (need_wake) notify_wake_locked();
        }

        void close_owner_sync(const void* owner) {
            if (thread_.is_current_thread()) {
                close_owner_on_shard(owner);
                return;
            }
            std::mutex done_mu;
            std::condition_variable done_cv;
            bool done = false;
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                if (stopping_) return;
                const bool need_wake = all_queues_empty_locked();
                pending_tasks_.push_back([this, owner, &done_mu, &done_cv, &done]() {
                    close_owner_on_shard(owner);
                    std::lock_guard<std::mutex> dlock(done_mu);
                    done = true;
                    done_cv.notify_all();
                });
                if (need_wake) notify_wake_locked();
            }
            std::unique_lock<std::mutex> dlock(done_mu);
            done_cv.wait(dlock, [&] { return done; });
        }

    private:
        bool all_queues_empty_locked() const noexcept {
            return pending_tcp_.empty() && pending_udp_.empty() && pending_tasks_.empty() &&
                   !pending_udp_sweep_;
        }

        // Queue-transition notification rule (`docs/optimization.md` §4.8):
        // producers notify iff all queues were empty under `queue_mu_`; the consumer
        // drains `wake_pipe_[0]` BEFORE swapping queues under `queue_mu_`.
        void notify_wake_locked() noexcept {
            if (wake_pipe_[1] >= 0) {
                const uint8_t b = 1;
                (void)::write(wake_pipe_[1], &b, 1);
            }
        }

        void drain_wake_pipe() noexcept {
            if (wake_pipe_[0] < 0) return;
            uint8_t sink[64];
            while (::read(wake_pipe_[0], sink, sizeof(sink)) > 0) {
            }
        }

        void close_wake_pipe() noexcept {
            for (int& fd : wake_pipe_) {
                if (fd >= 0) {
                    ::close(fd);
                    fd = -1;
                }
            }
        }

        void run() {
            PollReady events[128];
            int64_t last_sweep_sec = steady_sec_now();

            for (;;) {
                const int timeout_ms = (tcp_flows_.empty() && udp_flows_.empty()) ? -1 : 5000;
                const int nev = poller_.wait(events, 128, timeout_ms);
                const int64_t now_sec = steady_sec_now();
                const uint64_t now_wall = wall_sec_now();

                bool saw_wake = false;
                for (int i = 0; i < nev; ++i) {
                    const uintptr_t tok = events[i].token;
                    if (tok == kWakeToken) {
                        saw_wake = true;
                        continue;
                    }
                    const uintptr_t tag = tok & 3u;
                    void* ptr = reinterpret_cast<void*>(tok & ~uintptr_t(7u));
                    if (tag == kTagUdpTarget) {
                        auto* u = static_cast<UdpFlow*>(ptr);
                        if (!u->retired) {
                            handle_udp_event(u, events[i].revents, events[i].avail_bytes, now_sec,
                                             now_wall);
                        }
                    } else {
                        auto* f = static_cast<TcpFlow*>(ptr);
                        if (!f->retired) {
                            handle_tcp_event(f, tag == kTagTcpTarget, events[i].revents,
                                             events[i].avail_bytes, now_sec, now_wall);
                        }
                    }
                }

                flush_dead_lists();

                if (saw_wake) {
                    drain_wake_pipe();
                }
                if (!process_pending_queues(now_sec, now_wall)) {
                    flush_dead_lists();
                    break;
                }
                flush_dead_lists();

                if (now_sec - last_sweep_sec >= 5) {
                    last_sweep_sec = now_sec;
                    sweep_idle(now_sec);
                    flush_dead_lists();
                }
            }
        }

        bool process_pending_queues(int64_t now_sec, uint64_t now_wall) {
            std::vector<TcpAdoptSpec> q_tcp;
            std::vector<UdpAdoptSpec> q_udp;
            std::vector<std::function<void()>> q_tasks;
            bool sweep_udp = false;
            bool stopping_now = false;
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                q_tcp.swap(pending_tcp_);
                q_udp.swap(pending_udp_);
                q_tasks.swap(pending_tasks_);
                sweep_udp = pending_udp_sweep_;
                pending_udp_sweep_ = false;
                stopping_now = stopping_;
            }

            for (auto& spec : q_tcp) {
                register_tcp_flow(std::move(spec), now_sec, now_wall);
            }
            for (auto& spec : q_udp) {
                register_udp_flow(std::move(spec));
            }
            if (sweep_udp) {
                for (size_t i = 0; i < udp_flows_.size();) {
                    UdpFlow* u = udp_flows_[i];
                    if (!u->channel || !u->channel->active.load(std::memory_order_acquire)) {
                        retire_udp(u);
                    } else {
                        ++i;
                    }
                }
            }
            for (auto& task : q_tasks) {
                if (task) task();
            }
            return !stopping_now;
        }

        void close_owner_on_shard(const void* owner) {
            // Drain any pending adoptions first so newly queued flows for `owner`
            // are closed together in the same barrier.
            std::vector<TcpAdoptSpec> q_tcp;
            std::vector<UdpAdoptSpec> q_udp;
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                q_tcp.swap(pending_tcp_);
                q_udp.swap(pending_udp_);
            }
            const int64_t now_sec = steady_sec_now();
            const uint64_t now_wall = wall_sec_now();
            for (auto& s : q_tcp) {
                if (s.owner == owner) {
                    if (s.client_fd >= 0) ::close(s.client_fd);
                    if (s.target_fd >= 0) ::close(s.target_fd);
                } else {
                    register_tcp_flow(std::move(s), now_sec, now_wall);
                }
            }
            for (auto& s : q_udp) {
                if (s.owner == owner) {
                    if (s.channel) {
                        const int fd = s.channel->detach_fd_for_close();
                        if (fd >= 0) ::close(fd);
                    } else if (s.target_fd >= 0) {
                        ::close(s.target_fd);
                    }
                    if (s.on_retire) s.on_retire();
                } else {
                    register_udp_flow(std::move(s));
                }
            }

            for (size_t i = 0; i < tcp_flows_.size();) {
                TcpFlow* f = tcp_flows_[i];
                if (f->owner == owner) {
                    retire_tcp(f);
                } else {
                    ++i;
                }
            }
            for (size_t i = 0; i < udp_flows_.size();) {
                UdpFlow* u = udp_flows_[i];
                if (u->owner == owner) {
                    retire_udp(u);
                } else {
                    ++i;
                }
            }
            flush_dead_lists();
        }

        void register_tcp_flow(TcpAdoptSpec&& spec, int64_t now_sec, uint64_t now_wall) {
            uint8_t up_subkey[32];
            uint8_t down_subkey[32];
            if (!ss2022::derive_session_subkey(spec.method, spec.key.data(), spec.key.size(),
                                               spec.request_salt.data(), spec.request_salt.size(),
                                               up_subkey) ||
                !ss2022::derive_session_subkey(spec.method, spec.key.data(), spec.key.size(),
                                               spec.reply_salt.data(), spec.reply_salt.size(),
                                               down_subkey)) {
                if (spec.client_fd >= 0) ::close(spec.client_fd);
                if (spec.target_fd >= 0) ::close(spec.target_fd);
                return;
            }

            auto* f = new TcpFlow(std::move(spec), up_subkey, down_subkey, now_sec);
            f->list_idx = tcp_flows_.size();
            tcp_flows_.push_back(f);

            // If encrypted frames were already pipelined behind the handshake, decode and
            // forward them immediately before waiting for a new socket readiness edge.
            if (f->rx_avail() > 0 && f->target_tx_ring.size() < kTxHighWater) {
                pump_tcp_uplink(f, /*do_socket_recv=*/false, now_sec);
                if (f->retired) return;
            }
            update_tcp_masks(f);
            (void)now_wall;
        }

        void register_udp_flow(UdpAdoptSpec&& spec) {
            if (!spec.channel || !spec.channel->active.load(std::memory_order_acquire)) {
                if (spec.channel) {
                    const int fd = spec.channel->detach_fd_for_close();
                    if (fd >= 0) ::close(fd);
                } else if (spec.target_fd >= 0) {
                    ::close(spec.target_fd);
                }
                if (spec.on_retire) spec.on_retire();
                return;
            }
            auto* u = new UdpFlow(std::move(spec));
            u->list_idx = udp_flows_.size();
            udp_flows_.push_back(u);
            const uintptr_t tok = reinterpret_cast<uintptr_t>(u) | kTagUdpTarget;
            if (!poller_.update(u->target_fd, u->target_mask, kEvRead, tok)) {
                retire_udp(u);
            }
        }

        void update_tcp_masks(TcpFlow* f) {
            if (f->retired) return;

            if (f->client_eof && f->target_tx_ring.empty() && !f->target_shut_wr) {
                (void)::shutdown(f->target_fd, SHUT_WR);
                f->target_shut_wr = true;
            }
            if (f->target_eof && f->client_tx_ring.empty() && !f->client_shut_wr) {
                (void)::shutdown(f->client_fd, SHUT_WR);
                f->client_shut_wr = true;
            }
            if (f->client_eof && f->target_tx_ring.empty() && f->target_eof &&
                f->client_tx_ring.empty()) {
                retire_tcp(f);
                return;
            }

            // Hysteresis: pause reading when peer ring >= 256 KiB; resume once < 64 KiB.
            const bool pause_client_read =
                (f->client_mask & kEvRead) ? (f->target_tx_ring.size() >= kTxHighWater)
                                           : (f->target_tx_ring.size() >= kTxLowWater);
            const bool pause_target_read =
                (f->target_mask & kEvRead) ? (f->client_tx_ring.size() >= kTxHighWater)
                                           : (f->client_tx_ring.size() >= kTxLowWater);

            uint8_t want_client = 0;
            if (!f->client_eof && !pause_client_read) want_client |= kEvRead;
            if (!f->client_tx_ring.empty()) want_client |= kEvWrite;

            uint8_t want_target = 0;
            if (!f->target_eof && !pause_target_read) want_target |= kEvRead;
            if (!f->target_tx_ring.empty()) want_target |= kEvWrite;

            const uintptr_t ctok = reinterpret_cast<uintptr_t>(f) | kTagTcpClient;
            const uintptr_t ttok = reinterpret_cast<uintptr_t>(f) | kTagTcpTarget;
            if (!poller_.update(f->client_fd, f->client_mask, want_client, ctok) ||
                !poller_.update(f->target_fd, f->target_mask, want_target, ttok)) {
                retire_tcp(f);
            }
        }

        static bool flush_byte_ring(int fd, ContiguousByteRing& ring, int64_t& last_activity_sec,
                                    int64_t now_sec) noexcept {
            while (!ring.empty()) {
                struct iovec iov[2];
                const int cnt = ring.readable_iov(iov);
                ssize_t w = 0;
                if (cnt == 1) {
                    w = ::send(fd, iov[0].iov_base, iov[0].iov_len, io_send_flags());
                } else {
                    w = ::writev(fd, iov, cnt);
                }
                if (w > 0) {
                    ring.consume(static_cast<size_t>(w));
                    last_activity_sec = now_sec;
                    continue;
                }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
                return false;
            }
            return true;
        }

        void handle_tcp_event(TcpFlow* f, bool is_target, uint8_t revents, int64_t avail_hint,
                              int64_t now_sec, uint64_t now_wall) {
            if (is_target) {
                if (revents & kEvWrite) {
                    if (!flush_byte_ring(f->target_fd, f->target_tx_ring, f->last_activity_sec,
                                         now_sec)) {
                        retire_tcp(f);
                        return;
                    }
                    if (f->rx_avail() > 0 && f->target_tx_ring.size() < kTxLowWater) {
                        pump_tcp_uplink(f, /*do_socket_recv=*/false, now_sec);
                        if (f->retired) return;
                    }
                }
                if ((revents & kEvRead) && !f->target_eof &&
                    f->client_tx_ring.size() < kTxHighWater) {
                    pump_tcp_downlink(f, avail_hint, now_sec, now_wall);
                    if (f->retired) return;
                }
                if ((revents & kEvErr) && f->target_tx_ring.empty() && !f->target_eof) {
                    pump_tcp_downlink(f, avail_hint, now_sec, now_wall);
                    if (f->retired) return;
                }
            } else {
                if (revents & kEvWrite) {
                    if (!flush_byte_ring(f->client_fd, f->client_tx_ring, f->last_activity_sec,
                                         now_sec)) {
                        retire_tcp(f);
                        return;
                    }
                }
                if ((revents & kEvRead) && !f->client_eof &&
                    f->target_tx_ring.size() < kTxHighWater) {
                    pump_tcp_uplink(f, /*do_socket_recv=*/true, now_sec);
                    if (f->retired) return;
                }
                if ((revents & kEvErr) && !f->client_eof) {
                    pump_tcp_uplink(f, /*do_socket_recv=*/true, now_sec);
                    if (f->retired) return;
                }
            }
            update_tcp_masks(f);
        }

        // Zero-relocation multi-record TCP uplink (`docs/optimization.md` §2.2):
        // receives encrypted wire bytes into `f->wire_rx`, decrypts up to 32 records
        // in place (`in == out`), and scatter-writes plaintext slices straight to
        // `f->target_fd` via a single `::writev` before any buffer compaction.
        void pump_tcp_uplink(TcpFlow* f, bool do_socket_recv, int64_t now_sec) {
            bool allow_recv = do_socket_recv;
            while (f->target_tx_ring.size() < kTxHighWater) {
                if (allow_recv && !f->client_eof) {
                    if (f->rx_pos == f->rx_len) {
                        f->rx_pos = 0;
                        f->rx_len = 0;
                    } else if (f->wire_rx.capacity() - f->rx_len < 16 * 1024 && f->rx_pos > 0) {
                        const size_t rem = f->rx_len - f->rx_pos;
                        std::memmove(f->wire_rx.data(), f->wire_rx.data() + f->rx_pos, rem);
                        f->rx_pos = 0;
                        f->rx_len = rem;
                    }
                    const size_t need_cap =
                        (f->pending_chunk_len > 0)
                            ? (static_cast<size_t>(f->pending_chunk_len) + kAeadTagLen)
                            : kSealedLenSize;
                    if (f->rx_pos == 0 && f->wire_rx.capacity() < need_cap) {
                        f->wire_rx.ensure_capacity(need_cap, f->rx_len);
                    }

                    const size_t space = f->wire_rx.capacity() - f->rx_len;
                    if (space > 0) {
                        ssize_t n = 0;
                        do {
                            n = ::recv(f->client_fd, f->wire_rx.data() + f->rx_len, space,
                                       MSG_DONTWAIT);
                        } while (n < 0 && errno == EINTR);

                        if (n > 0) {
                            f->rx_len += static_cast<size_t>(n);
                            f->last_activity_sec = now_sec;
                            // Only attempt another recv round if we filled the buffer completely.
                            if (static_cast<size_t>(n) < space) allow_recv = false;
                        } else if (n == 0) {
                            f->client_eof = true;
                            allow_recv = false;
                        } else {
                            allow_recv = false;
                            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                                retire_tcp(f);
                                return;
                            }
                        }
                    } else {
                        allow_recv = false;
                    }
                }

                struct iovec iov[32];
                int iov_cnt = 0;
                size_t batch_plain_bytes = 0;

                while (iov_cnt < 32) {
                    if (f->pending_chunk_len == 0) {
                        if (f->rx_avail() < kSealedLenSize) break;
                        uint8_t len_plain[2];
                        if (!f->up.open_to(f->up_counter, f->rx_data(), kSealedLenSize, nullptr, 0,
                                           len_plain)) {
                            retire_tcp(f);
                            return;
                        }
                        const uint16_t clen =
                            static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
                        if (clen == 0 || (f->method.is_classic() && (clen & 0xC000u) != 0)) {
                            retire_tcp(f);
                            return;
                        }
                        f->rx_pos += kSealedLenSize;
                        f->up_counter += 1;
                        f->pending_chunk_len = clen;
                    }

                    const size_t plain_len = f->pending_chunk_len;
                    const size_t sealed_len = plain_len + kAeadTagLen;
                    if (f->rx_avail() < sealed_len) break;

                    uint8_t* chunk_ptr = f->rx_data();
                    if (!f->up.open_to(f->up_counter, chunk_ptr, sealed_len, nullptr, 0,
                                       chunk_ptr)) {
                        retire_tcp(f);
                        return;
                    }
                    f->rx_pos += sealed_len;
                    f->up_counter += 1;
                    f->pending_chunk_len = 0;

                    if (iov_cnt > 0 &&
                        static_cast<uint8_t*>(iov[iov_cnt - 1].iov_base) +
                                iov[iov_cnt - 1].iov_len ==
                            chunk_ptr) {
                        iov[iov_cnt - 1].iov_len += plain_len;
                    } else {
                        iov[iov_cnt].iov_base = chunk_ptr;
                        iov[iov_cnt].iov_len = plain_len;
                        ++iov_cnt;
                    }
                    batch_plain_bytes += plain_len;
                }

                // Flush all in-place plaintext slices BEFORE any `memmove` compaction.
                if (iov_cnt > 0) {
                    if (!write_or_stage_iov(f->target_fd, f->target_tx_ring, iov, iov_cnt,
                                            batch_plain_bytes, f->counters, /*is_uplink=*/true,
                                            f->last_activity_sec, now_sec)) {
                        retire_tcp(f);
                        return;
                    }
                    if (f->rx_pos == f->rx_len) {
                        f->rx_pos = 0;
                        f->rx_len = 0;
                    }
                }

                if (f->client_eof) {
                    // Truncated trailing ciphertext or mid-chunk EOF is a framing error.
                    if (f->pending_chunk_len != 0 || f->rx_avail() != 0) {
                        retire_tcp(f);
                        return;
                    }
                    break;
                }

                // If we still have complete frames in `wire_rx` (because `iov_cnt == 32`
                // capped the batch) and `target_tx_ring` is below high-watermark, keep decoding.
                const size_t next_need =
                    (f->pending_chunk_len > 0)
                        ? (static_cast<size_t>(f->pending_chunk_len) + kAeadTagLen)
                        : kSealedLenSize;
                if (f->rx_avail() >= next_need) continue;

                // If a large frame straddles the end of `wire_rx` and `allow_recv` is still
                // true, compact once (after `iov` has been flushed!) and pull the tail.
                if (allow_recv) continue;
                break;
            }
        }

        // Zero-relocation TCP downlink (`docs/optimization.md` §2.1):
        // - SIP022: `::recv(target_fd, slab + gap, 65535)` + in-place seal + 1 `::send`.
        // - Classic SS: 4-slot `::readv(target_fd, iov, 4)` of `16,383 B` directly behind
        //   the four `18 B` length-tag / `16 B` payload-tag gaps + in-place seal + 1 `::send`,
        //   producing 100% contiguous wire ciphertext with zero `memcpy` and zero 4B tail splits.
        void pump_tcp_downlink(TcpFlow* f, int64_t avail_hint, int64_t now_sec, uint64_t now_wall) {
            int64_t rem_hint = avail_hint;
            for (int round = 0; round < 4 && !f->target_eof &&
                                f->client_tx_ring.size() < kTxHighWater;
                 ++round) {
                const size_t read_bytes = pump_tcp_downlink_once(f, now_sec, now_wall);
                if (f->retired || read_bytes == 0 || !f->client_tx_ring.empty()) return;
                if (rem_hint >= 0) {
                    rem_hint -= static_cast<int64_t>(read_bytes);
                    if (rem_hint <= 0) return;
                } else {
                    const size_t max_ask =
                        f->method.is_classic() ? (4 * kClassicMaxChunk) : kSip022MaxChunk;
                    if (read_bytes < max_ask) return;
                }
            }
        }

        size_t pump_tcp_downlink_once(TcpFlow* f, int64_t now_sec, uint64_t now_wall) {
            uint8_t* const slab = io_slab_.data();

            if (!f->method.is_classic()) {
                const size_t salt_sz = f->reply_salt.size();
                const size_t hdr_plain_len = 1 + 8 + f->request_salt.size() + 2;
                const size_t prefix_len =
                    f->header_sent ? kSealedLenSize : (salt_sz + hdr_plain_len + kAeadTagLen);

                ssize_t n = 0;
                do {
                    n = ::recv(f->target_fd, slab + prefix_len, kSip022MaxChunk, MSG_DONTWAIT);
                } while (n < 0 && errno == EINTR);

                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
                    retire_tcp(f);
                    return 0;
                }
                if (n == 0) {
                    f->target_eof = true;
                    return 0;
                }

                const size_t plain_len = static_cast<size_t>(n);
                f->last_activity_sec = now_sec;
                f->counters.add_down(plain_len);

                if (!f->header_sent) {
                    f->header_sent = true;
                    std::memcpy(slab, f->reply_salt.data(), salt_sz);
                    uint8_t hdr_plain[1 + 8 + 32 + 2];
                    size_t hp = 0;
                    hdr_plain[hp++] = 1;  // StreamType::Server
                    for (int i = 0; i < 8; ++i) {
                        hdr_plain[hp++] = static_cast<uint8_t>(now_wall >> (56 - i * 8));
                    }
                    std::memcpy(hdr_plain + hp, f->request_salt.data(), f->request_salt.size());
                    hp += f->request_salt.size();
                    hdr_plain[hp++] = static_cast<uint8_t>(plain_len >> 8);
                    hdr_plain[hp++] = static_cast<uint8_t>(plain_len & 0xFF);

                    if (!f->down.seal_to(0, hdr_plain, hp, nullptr, 0, slab + salt_sz) ||
                        !f->down.seal_to(1, slab + prefix_len, plain_len, nullptr, 0,
                                         slab + prefix_len)) {
                        retire_tcp(f);
                        return 0;
                    }
                    f->down_counter = 2;
                } else {
                    const uint8_t len_plain[2] = {static_cast<uint8_t>(plain_len >> 8),
                                                  static_cast<uint8_t>(plain_len & 0xFF)};
                    if (!f->down.seal_to(f->down_counter, len_plain, 2, nullptr, 0, slab) ||
                        !f->down.seal_to(f->down_counter + 1, slab + kSealedLenSize, plain_len,
                                         nullptr, 0, slab + kSealedLenSize)) {
                        retire_tcp(f);
                        return 0;
                    }
                    f->down_counter += 2;
                }

                const size_t wire_len = prefix_len + plain_len + kAeadTagLen;
                struct iovec out_iov{slab, wire_len};
                if (!write_or_stage_iov(f->client_fd, f->client_tx_ring, &out_iov, 1, /*credit=*/0,
                                        f->counters, /*is_uplink=*/false, f->last_activity_sec,
                                        now_sec)) {
                    retire_tcp(f);
                    return 0;
                }
                return plain_len;
            }

            // Classic SS 4-slot scatter-read behind exact 18B/16B record gaps.
            constexpr int kSlots = 4;
            constexpr size_t kSlotWireStride = kSealedLenSize + kClassicMaxChunk + kAeadTagLen;
            const size_t salt_prefix = f->header_sent ? 0 : f->reply_salt.size();

            struct iovec r_iov[kSlots];
            for (int k = 0; k < kSlots; ++k) {
                r_iov[k].iov_base = slab + salt_prefix + k * kSlotWireStride + kSealedLenSize;
                r_iov[k].iov_len = kClassicMaxChunk;
            }

            ssize_t n = 0;
            do {
                n = ::readv(f->target_fd, r_iov, kSlots);
            } while (n < 0 && errno == EINTR);

            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
                retire_tcp(f);
                return 0;
            }
            if (n == 0) {
                f->target_eof = true;
                return 0;
            }

            const size_t total_read = static_cast<size_t>(n);
            size_t rem = total_read;
            f->last_activity_sec = now_sec;
            f->counters.add_down(rem);

            if (!f->header_sent) {
                f->header_sent = true;
                std::memcpy(slab, f->reply_salt.data(), salt_prefix);
            }

            size_t wire_end = salt_prefix;
            for (int k = 0; k < kSlots && rem > 0; ++k) {
                const size_t take = std::min(rem, kClassicMaxChunk);
                uint8_t* slot_ptr = slab + salt_prefix + k * kSlotWireStride;
                const uint8_t len_plain[2] = {static_cast<uint8_t>(take >> 8),
                                              static_cast<uint8_t>(take & 0xFF)};
                if (!f->down.seal_to(f->down_counter, len_plain, 2, nullptr, 0, slot_ptr) ||
                    !f->down.seal_to(f->down_counter + 1, slot_ptr + kSealedLenSize, take, nullptr,
                                     0, slot_ptr + kSealedLenSize)) {
                    retire_tcp(f);
                    return 0;
                }
                f->down_counter += 2;
                wire_end = salt_prefix + k * kSlotWireStride + kSealedLenSize + take + kAeadTagLen;
                rem -= take;
            }

            struct iovec out_iov{slab, wire_end};
            if (!write_or_stage_iov(f->client_fd, f->client_tx_ring, &out_iov, 1, /*credit=*/0,
                                    f->counters, /*is_uplink=*/false, f->last_activity_sec,
                                    now_sec)) {
                retire_tcp(f);
                return 0;
            }
            return total_read;
        }

        static bool write_or_stage_iov(int fd, ContiguousByteRing& ring, const struct iovec* iov,
                                       int iov_cnt, size_t credit_bytes,
                                       const FastTrafficCounters& counters, bool is_uplink,
                                       int64_t& last_activity_sec, int64_t now_sec) {
            size_t total_len = 0;
            for (int i = 0; i < iov_cnt; ++i) total_len += iov[i].iov_len;

            size_t sent = 0;
            if (ring.empty()) {
                for (;;) {
                    ssize_t w = (iov_cnt == 1)
                                    ? ::send(fd, iov[0].iov_base, iov[0].iov_len, io_send_flags())
                                    : ::writev(fd, iov, iov_cnt);
                    if (w >= 0) {
                        sent = static_cast<size_t>(w);
                        if (sent > 0) last_activity_sec = now_sec;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        sent = 0;
                        break;
                    }
                    return false;
                }
            }

            if (credit_bytes > 0) {
                if (is_uplink) counters.add_up(credit_bytes);
                else counters.add_down(credit_bytes);
            }

            if (sent < total_len) {
                size_t skip = sent;
                for (int i = 0; i < iov_cnt; ++i) {
                    if (skip >= iov[i].iov_len) {
                        skip -= iov[i].iov_len;
                        continue;
                    }
                    const auto* base = static_cast<const uint8_t*>(iov[i].iov_base) + skip;
                    ring.append(base, iov[i].iov_len - skip);
                    skip = 0;
                }
            }
            return true;
        }

        // Zero-relocation UDP downlink: receives reply payload straight at its final wire
        // offset behind the pre-encoded `SOCKS5_ADDR`, seals in place, and sends back to
        // the latest roaming peer address.
        void handle_udp_event(UdpFlow* u, uint8_t revents, int64_t avail_hint, int64_t now_sec,
                              uint64_t now_wall) {
            if (!(revents & (kEvRead | kEvErr))) return;

            uint8_t* const slab = io_slab_.data();
            const size_t slab_cap = io_slab_.capacity();
            const size_t payload_off =
                ss2022::udp_server_payload_offset(u->method, u->socks_addr_len);
            if (payload_off + 16 + 1500 > slab_cap) return;
            const size_t max_payload = std::min<size_t>(65'535 - payload_off - 16,
                                                        slab_cap - payload_off - 16);

            int64_t rem_hint = avail_hint;
            for (int round = 0; round < 32; ++round) {
                ssize_t n = 0;
                do {
                    n = ::recv(u->target_fd, slab + payload_off, max_payload, MSG_DONTWAIT);
                } while (n < 0 && errno == EINTR);

                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    retire_udp(u);
                    return;
                }
                if (n == 0) {
                    if (rem_hint >= 0) break;
                    continue;
                }

                const size_t plain_len = static_cast<size_t>(n);
                u->channel->last_activity_sec.store(now_sec, std::memory_order_relaxed);

                sockaddr_storage peer_ss{};
                socklen_t peer_len = 0;
                if (u->peer && u->peer->load(peer_ss, peer_len) && peer_len > 0) {
                    size_t wire_len = 0;
                    if (u->method.is_classic()) {
                        wire_len = ss2022::seal_classic_udp_packet_inplace(
                            u->method, u->user_key.data(), u->user_key.size(), u->socks_addr,
                            u->socks_addr_len, slab + payload_off, plain_len,
                            /*payload_in_place=*/true, slab, slab_cap);
                    } else {
                        const uint64_t spkt_id =
                            u->server_packet_id
                                ? u->server_packet_id->fetch_add(1, std::memory_order_relaxed)
                                : 0;
                        wire_len = ss2022::seal_udp_server_packet_inplace(
                            u->method, u->user_key.data(), u->user_key.size(), u->xchacha.get(),
                            u->server_session_id, spkt_id, now_wall, u->client_session_id,
                            u->socks_addr, u->socks_addr_len, slab + payload_off, plain_len,
                            /*payload_in_place=*/true, slab, slab_cap);
                    }
                    if (wire_len > 0) {
                        const ssize_t s =
                            ::sendto(u->udp_fd, slab, wire_len, io_send_flags(),
                                     reinterpret_cast<const sockaddr*>(&peer_ss), peer_len);
                        if (s > 0) {
                            u->channel->counters.add_down(plain_len);
                        }
                    }
                }

                // When `kqueue` reports exact queued socket bytes (`avail_hint >= 0`), stop as
                // soon as the single queued datagram is consumed instead of burning a trailing
                // `EAGAIN` `recv()` syscall; level-triggered `EVFILT_READ` re-fires if any
                // tiny datagram arrived concurrently.
                if (rem_hint >= 0) {
                    rem_hint -= static_cast<int64_t>(plain_len) + 32;
                    if (rem_hint <= 0) break;
                }
            }
        }

        void sweep_idle(int64_t now_sec) {
            for (size_t i = 0; i < tcp_flows_.size();) {
                TcpFlow* f = tcp_flows_[i];
                if (now_sec - f->last_activity_sec >= f->idle_timeout_sec) {
                    retire_tcp(f);
                } else {
                    f->target_tx_ring.trim_if_empty(0);
                    f->client_tx_ring.trim_if_empty(0);
                    ++i;
                }
            }
            for (size_t i = 0; i < udp_flows_.size();) {
                UdpFlow* u = udp_flows_[i];
                const int64_t last_act =
                    u->channel ? u->channel->last_activity_sec.load(std::memory_order_relaxed) : 0;
                if (!u->channel || !u->channel->active.load(std::memory_order_relaxed) ||
                    (now_sec - last_act >= u->idle_timeout_sec)) {
                    retire_udp(u);
                } else {
                    ++i;
                }
            }
        }

        void retire_tcp(TcpFlow* f) noexcept {
            if (f->retired) return;
            f->retired = true;

            if (f->client_fd >= 0) {
                poller_.remove(f->client_fd, f->client_mask);
                ::close(f->client_fd);
                f->client_fd = -1;
            }
            if (f->target_fd >= 0) {
                poller_.remove(f->target_fd, f->target_mask);
                ::close(f->target_fd);
                f->target_fd = -1;
            }

            const size_t idx = f->list_idx;
            TcpFlow* back = tcp_flows_.back();
            tcp_flows_[idx] = back;
            back->list_idx = idx;
            tcp_flows_.pop_back();

            dead_tcp_.push_back(f);
        }

        void retire_udp(UdpFlow* u) noexcept {
            if (u->retired) return;
            u->retired = true;

            if (u->target_fd >= 0) {
                poller_.remove(u->target_fd, u->target_mask);
                u->target_fd = -1;
            }
            if (u->channel) {
                const int fd = u->channel->detach_fd_for_close();
                if (fd >= 0) ::close(fd);
            }
            if (u->on_retire) {
                auto cb = std::move(u->on_retire);
                cb();
            }

            const size_t idx = u->list_idx;
            UdpFlow* back = udp_flows_.back();
            udp_flows_[idx] = back;
            back->list_idx = idx;
            udp_flows_.pop_back();

            dead_udp_.push_back(u);
        }

        static void close_and_delete_tcp(TcpFlow* f) noexcept {
            if (f->client_fd >= 0) ::close(f->client_fd);
            if (f->target_fd >= 0) ::close(f->target_fd);
            delete f;
        }

        static void close_and_delete_udp(UdpFlow* u) noexcept {
            if (u->channel) {
                const int fd = u->channel->detach_fd_for_close();
                if (fd >= 0) ::close(fd);
            } else if (u->target_fd >= 0) {
                ::close(u->target_fd);
            }
            if (u->on_retire) {
                auto cb = std::move(u->on_retire);
                cb();
            }
            delete u;
        }

        void flush_dead_lists() noexcept {
            for (TcpFlow* f : dead_tcp_) delete f;
            dead_tcp_.clear();
            for (UdpFlow* u : dead_udp_) delete u;
            dead_udp_.clear();
        }

        SsRelayPoller poller_;
        int wake_pipe_[2]{-1, -1};
        uint8_t wake_mask_{0};
        CompactThread thread_;
        AlignedRawBuf io_slab_;

        std::mutex queue_mu_;
        bool stopping_{false};
        bool pending_udp_sweep_{false};
        std::vector<TcpAdoptSpec> pending_tcp_;
        std::vector<UdpAdoptSpec> pending_udp_;
        std::vector<std::function<void()>> pending_tasks_;

        std::vector<TcpFlow*> tcp_flows_;
        std::vector<UdpFlow*> udp_flows_;
        SmallVec<TcpFlow*, 16> dead_tcp_;
        SmallVec<UdpFlow*, 16> dead_udp_;
    };

    SsRelayReactor() = default;

    bool start() {
        for (size_t i = 0; i < kNumShards; ++i) {
            if (!shards_[i].start()) {
                for (size_t j = 0; j < i; ++j) shards_[j].stop();
                return false;
            }
        }
        return true;
    }

    void stop_all() {
        for (size_t i = 0; i < kNumShards; ++i) {
            shards_[i].stop();
        }
    }

    std::atomic<size_t> next_shard_{0};
    std::array<Shard, kNumShards> shards_;
};

// Bounded LIFO reusable 1 MiB-stack handshake worker pool with automatic
// overflow to `spawn_detached_worker` so slow anti-probing drains or blocking
// Landing connections can never starve incoming handshakes.
struct HandshakeWorkerPool {
    static constexpr size_t kMaxWarmWorkers = 24;

    std::mutex mu;
    std::condition_variable cv;
    bool stopping{false};
    size_t idle_workers{0};
    size_t live_workers{0};
    size_t spawning_workers{0};
    size_t detached_workers{0};
    size_t joining_calls{0};
    std::vector<std::function<void()>> queue;
    std::vector<CompactThread> threads;
    void (*before_spawn_for_test)(){nullptr};

    HandshakeWorkerPool() { threads.reserve(kMaxWarmWorkers); }
    ~HandshakeWorkerPool() { shutdown(); }

    HandshakeWorkerPool(const HandshakeWorkerPool&) = delete;
    HandshakeWorkerPool& operator=(const HandshakeWorkerPool&) = delete;

    // Returns true iff `fn` was accepted and will be executed by a worker.
    // Returns false (when stopping) or throws ONLY before `fn` is queued, leaving
    // descriptor ownership strictly with the caller.
    bool dispatch(std::function<void()> fn) {
        bool spawn_warm = false;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (stopping) return false;
            if (idle_workers > queue.size()) {
                queue.push_back(std::move(fn));
                cv.notify_all();
                return true;
            }
            if (live_workers < kMaxWarmWorkers) {
                if (threads.size() + spawning_workers >= threads.capacity()) {
                    threads.reserve(threads.size() + spawning_workers + 1);
                }
                ++live_workers;
                ++spawning_workers;
                spawn_warm = true;
            } else {
                ++detached_workers;
            }
        }

        if (spawn_warm) {
            CompactThread t;
            try {
                if (before_spawn_for_test) before_spawn_for_test();
                t = CompactThread([this] { loop(); });
            } catch (...) {
                std::lock_guard<std::mutex> lock(mu);
                --spawning_workers;
                --live_workers;
                if (!stopping && live_workers > 0) {
                    queue.push_back(std::move(fn));
                    cv.notify_all();
                    return true;
                }
                cv.notify_all();
                throw;
            }

            std::lock_guard<std::mutex> lock(mu);
            --spawning_workers;
            threads.push_back(std::move(t));
            if (stopping) {
                cv.notify_all();
                return false;
            }
            queue.push_back(std::move(fn));
            cv.notify_all();
            return true;
        }

        try {
            if (before_spawn_for_test) before_spawn_for_test();
            auto detached_fn = [this, fn = std::move(fn)]() mutable {
                struct DetachedGuard {
                    HandshakeWorkerPool* pool;
                    ~DetachedGuard() {
                        std::lock_guard<std::mutex> lock(pool->mu);
                        --pool->detached_workers;
                        if (pool->stopping && pool->detached_workers == 0) {
                            pool->cv.notify_all();
                        }
                    }
                } guard{this};
                try {
                    if (fn) fn();
                } catch (...) {
                }
            };
            spawn_detached_worker(std::move(detached_fn));
            return true;
        } catch (...) {
            std::lock_guard<std::mutex> lock(mu);
            --detached_workers;
            if (stopping && detached_workers == 0) cv.notify_all();
            throw;
        }
    }

    void shutdown() {
        for (;;) {
            std::vector<CompactThread> to_join;
            {
                std::unique_lock<std::mutex> lock(mu);
                stopping = true;
                cv.notify_all();
                cv.wait(lock, [&] { return spawning_workers == 0; });
                if (threads.empty()) {
                    cv.wait(lock, [&] {
                        return spawning_workers == 0 && joining_calls == 0 &&
                               detached_workers == 0 && live_workers == 0 && threads.empty();
                    });
                    return;
                }
                to_join.swap(threads);
                ++joining_calls;
                cv.notify_all();
            }
            for (auto& t : to_join) {
                if (t.joinable()) t.join();
            }
            std::lock_guard<std::mutex> lock(mu);
            --joining_calls;
            cv.notify_all();
        }
    }

    void loop() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu);
                ++idle_workers;
                cv.wait(lock, [&] { return stopping || !queue.empty(); });
                --idle_workers;
                if (queue.empty()) {
                    --live_workers;
                    cv.notify_all();
                    return;
                }
                task = std::move(queue.back());
                queue.pop_back();
            }
            if (task) {
                try {
                    task();
                } catch (...) {
                }
            }
        }
    }
};

}  // namespace kerlico::ss_detail
