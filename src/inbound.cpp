#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "inbound.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "ss_io.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

namespace {

constexpr size_t kClassicMaxChunk = 0x3FFF;
constexpr size_t kAeadTagLen = 16;
constexpr size_t kSealedLenSize = 2 + kAeadTagLen;
constexpr size_t kMaxResponseOverhead = 32 + (1 + 8 + 32 + 2 + kAeadTagLen) + kAeadTagLen;
// Pack multiple chunks (especially Classic 16,383 B frames and 1B/4B 64 KiB remainders)
// into a single `write_all` batch on non-adopted streams.
constexpr size_t kCoalescedTxBufCap = 128 * 1024 + 512;

// SIP022 uses all 16 length bits. Only classic AEAD reserves the top two.
size_t max_chunk(const Method& method) noexcept {
    return method.is_classic() ? kClassicMaxChunk : 0xFFFF;
}

constexpr int kLandingTimeoutMs = 10'000;
constexpr int kHandshakeTimeoutMs = 15'000;
constexpr int kSteadyIdleTimeoutMs = 300'000;
constexpr int kSteadyRecvSliceMs = 30'000;
constexpr int64_t kSteadyIdleTimeoutSec = 300;
constexpr int64_t kUdpIdleTimeoutSec = 300;
constexpr int kUdpPollSliceMs = 500;
constexpr size_t kMaxUdpSessionsPerGen = 16384;

constexpr size_t kMaxUdpQueueBytes = 256 * 1024;
constexpr size_t kMaxUdpQueuePackets = 256;
constexpr size_t kMaxUdpTargetsPerSession = 1024;

int64_t now_steady_sec() noexcept {
    return ss_detail::steady_sec_now();
}

int send_flags() noexcept {
    return ss_detail::io_send_flags();
}

void set_socket_nosigpipe(int fd, bool tcp) noexcept {
    if (tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

void tune_udp_socket_buffers(int fd) noexcept {
    if (fd < 0) return;
    for (int sz : {4 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {4 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

void set_socket_timeouts(int fd, int timeout_ms) noexcept {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout_ms % 1000) * 1000);
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

bool parse_ip_sockaddr(const std::string& raw_ip, uint16_t port, sockaddr_storage& ss,
                       socklen_t& ss_len, int& family) {
    std::string ip = strip_brackets(raw_ip);
    std::memset(&ss, 0, sizeof(ss));
    in_addr v4{};
    if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        ss_len = sizeof(sockaddr_in);
        family = AF_INET;
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        ss_len = sizeof(sockaddr_in6);
        family = AF_INET6;
        return true;
    }
    return false;
}

uint16_t socket_bound_port(int fd) noexcept {
    if (fd < 0) return 0;
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) < 0) return 0;
    if (ss.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
    }
    return 0;
}

std::vector<std::string> resolve_endpoint_ips(const std::string& raw_address,
                                              const std::shared_ptr<DnsResolver>& dns) {
    std::string host = strip_brackets(raw_address);
    if (host.empty()) return {};
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
        ::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        return {host};
    }
    if (dns) return dns->lookup(host);
    DnsResolver fallback;
    return fallback.lookup(host);
}

uint64_t hash_sockaddr(const sockaddr_storage& ss) noexcept {
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        uint32_t ip = 0;
        uint16_t port = 0;
        std::memcpy(&ip, &s4->sin_addr, 4);
        std::memcpy(&port, &s4->sin_port, 2);
        uint64_t k = (uint64_t(ip) << 32) | (uint64_t(port) << 16) | uint64_t(AF_INET);
        k = (k ^ (k >> 30)) * 0xBF58476D1CE4E5B9ULL;
        k = (k ^ (k >> 27)) * 0x94D049BB133111EBULL;
        return k ^ (k >> 31);
    }
    uint64_t h = 14695981039346656037ull;
    auto mix = [&](const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) {
            h ^= b[i];
            h *= 1099511628211ull;
        }
    };
    uint16_t fam = static_cast<uint16_t>(ss.ss_family);
    mix(&fam, sizeof(fam));
    if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        mix(&s6->sin6_addr, sizeof(s6->sin6_addr));
        mix(&s6->sin6_port, sizeof(s6->sin6_port));
    }
    return h;
}

int connect_tcp_timeout(const std::string& ip, uint16_t port, int timeout_ms) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_ip_sockaddr(ip, port, ss, ss_len, family)) return -1;

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_socket_nosigpipe(fd, /*tcp=*/true);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        ::close(fd);
        return -1;
    }

    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            return -1;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0) {
            ::close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            ::close(fd);
            return -1;
        }
    }

    if (::fcntl(fd, F_SETFL, flags) < 0) {
        ::close(fd);
        return -1;
    }
    set_socket_timeouts(fd, timeout_ms);
    return fd;
}

// Deadline-aware buffered read for TCP handshake: pulls up to 2048B per recv
// into `buf` until at least `min_needed` bytes are available or `deadline` passes.
bool read_into_until(int fd, std::vector<uint8_t>& buf, size_t min_needed,
                     std::chrono::steady_clock::time_point deadline) {
    while (buf.size() < min_needed) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (rem_ms <= 0) rem_ms = 1;
        pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;

        uint8_t tmp[2048];
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        buf.insert(buf.end(), tmp, tmp + n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t length) noexcept {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

uint64_t now_timestamp() noexcept {
    return ss_detail::wall_sec_now();
}

bool timestamp_valid(uint64_t stamp, uint64_t now) noexcept {
    return now > stamp ? (now - stamp <= TIMESTAMP_MAX_DIFF)
                       : (stamp - now <= TIMESTAMP_MAX_DIFF);
}

struct Hash16Hasher {
    size_t operator()(const std::array<uint8_t, 16>& h) const noexcept {
        uint64_t w0 = 0;
        uint64_t w1 = 0;
        std::memcpy(&w0, h.data(), 8);
        std::memcpy(&w1, h.data() + 8, 8);
        return static_cast<size_t>((w0 ^ (w1 * 0x9E3779B97F4A7C15ULL)));
    }
};

// Room for a full frame, including the salt and first response header.
struct WireRxBuffer {
    AlignedRawBuf buf;
    size_t pos{0};
    size_t len{0};
    size_t pending_plain{0};

    explicit WireRxBuffer(const Method& method)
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

    size_t open_payload(const AeadCipher& cipher, uint64_t counter, size_t length,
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
                    (now_steady_sec() - last_io_sec->load(std::memory_order_relaxed) <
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
                last_io_sec->store(now_steady_sec(), std::memory_order_relaxed);
            }
            len += static_cast<size_t>(n);
        }
        return true;
    }
};

// ------------------------ Server TCP Stream ---------------------------------

class Ss2022Stream : public InboundStream {
public:
    Ss2022Stream(int fd, Method method, std::vector<uint8_t> key,
                 std::vector<uint8_t> request_salt, std::vector<uint8_t> reply_salt,
                 std::vector<uint8_t> initial_data,
                 const uint8_t* wire_leftover = nullptr, size_t wire_leftover_len = 0,
                 uint64_t initial_up_counter = 2,
                 Ss2022Inbound* owner = nullptr,
                 std::shared_ptr<ss_detail::SsRelayReactor> reactor = nullptr)
        : fd_(fd),
          method_(method),
          key_(std::move(key)),
          request_salt_(std::move(request_salt)),
          reply_salt_(std::move(reply_salt)),
          up_counter_(initial_up_counter),
          tx_buf_(std::max(kCoalescedTxBufCap, max_chunk(method) + kMaxResponseOverhead)),
          wire_rx_(method),
          initial_data_(std::move(initial_data)),
          owner_(owner),
          reactor_(std::move(reactor)) {
        if (wire_leftover != nullptr && wire_leftover_len > 0) {
            wire_rx_.seed(wire_leftover, wire_leftover_len);
        }
        uint8_t subkey[32];
        derive_session_subkey(method_, key_.data(), key_.size(), request_salt_.data(),
                              request_salt_.size(), subkey);
        up_.emplace(method_.kind, subkey, key_.size());
        derive_session_subkey(method_, key_.data(), key_.size(), reply_salt_.data(),
                              reply_salt_.size(), subkey);
        down_.emplace(method_.kind, subkey, key_.size());
    }

    ~Ss2022Stream() override {
        if (fd_ >= 0) {
            if (owner_ != nullptr) owner_->untrack_fd(fd_);
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec, const uint8_t* initial_uplink,
                                 size_t initial_uplink_len) override {
        if (fd_ < 0 || target_fd < 0 || header_sent_ || owner_ == nullptr || !reactor_) {
            return false;
        }

        const int orig_client_fl = ::fcntl(fd_, F_GETFL, 0);
        const int orig_target_fl = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_client_fl < 0 || orig_target_fl < 0) return false;
        if (!ss_detail::set_nonblocking_no_timeouts(fd_, /*is_tcp=*/true)) return false;
        if (!ss_detail::set_nonblocking_no_timeouts(target_fd, /*is_tcp=*/true)) {
            (void)::fcntl(fd_, F_SETFL, orig_client_fl);
            return false;
        }

        // Gather any already-decrypted uplink bytes in strict stream order:
        //   1) `PrebufferedStream` sniffed prefix (`initial_uplink`)
        //   2) unread handshake chunk-1 bytes (`initial_data_`)
        //   3) unread short-read plaintext in `wire_rx_.pending_plain`
        struct iovec init_iov[3];
        int init_cnt = 0;
        size_t total_init_plain = 0;
        if (initial_uplink != nullptr && initial_uplink_len > 0) {
            init_iov[init_cnt++] = {const_cast<uint8_t*>(initial_uplink), initial_uplink_len};
            total_init_plain += initial_uplink_len;
        }
        if (initial_pos_ < initial_data_.size()) {
            const size_t rem = initial_data_.size() - initial_pos_;
            init_iov[init_cnt++] = {initial_data_.data() + initial_pos_, rem};
            total_init_plain += rem;
        }
        if (wire_rx_.pending_plain > 0) {
            init_iov[init_cnt++] = {const_cast<uint8_t*>(wire_rx_.data()), wire_rx_.pending_plain};
            total_init_plain += wire_rx_.pending_plain;
        }

        ss_detail::TcpAdoptSpec spec;
        spec.owner = owner_;
        spec.target_fd = target_fd;
        spec.method = method_;
        spec.key = key_;
        spec.request_salt = request_salt_;
        spec.reply_salt = reply_salt_;
        spec.up_counter = up_counter_;
        spec.counters = counters;
        spec.idle_timeout_sec = idle_timeout_sec;

        // Flush initial plaintext immediately on the calling core to eliminate
        // first-packet wakeup latency on request-response flows.
        if (total_init_plain > 0) {
            ss_detail::FastTrafficCounters fast_c(counters);
            fast_c.add_up(total_init_plain);

            size_t sent = 0;
            for (;;) {
                const ssize_t w =
                    (init_cnt == 1)
                        ? ::send(target_fd, init_iov[0].iov_base, init_iov[0].iov_len, send_flags())
                        : ::writev(target_fd, init_iov, init_cnt);
                if (w >= 0) {
                    sent = static_cast<size_t>(w);
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    sent = 0;
                    break;
                }
                // Fatal target write failure after taking ownership: close both descriptors.
                ::close(target_fd);
                owner_->untrack_fd(fd_);
                ::shutdown(fd_, SHUT_RDWR);
                ::close(fd_);
                fd_ = -1;
                return true;
            }

            if (sent < total_init_plain) {
                spec.pending_target_tx.reserve(total_init_plain - sent);
                size_t skip = sent;
                for (int i = 0; i < init_cnt; ++i) {
                    if (skip >= init_iov[i].iov_len) {
                        skip -= init_iov[i].iov_len;
                        continue;
                    }
                    const auto* p = static_cast<const uint8_t*>(init_iov[i].iov_base) + skip;
                    spec.pending_target_tx.insert(spec.pending_target_tx.end(), p,
                                                  p + (init_iov[i].iov_len - skip));
                    skip = 0;
                }
            }
        }

        initial_pos_ = initial_data_.size();
        std::vector<uint8_t>().swap(initial_data_);
        if (wire_rx_.pending_plain > 0) {
            const size_t p = wire_rx_.pending_plain;
            wire_rx_.pending_plain = 0;
            wire_rx_.consume(p + kAeadTagLen);
        }

        if (wire_rx_.avail() > 0) {
            spec.seeded_wire_rx.assign(wire_rx_.data(), wire_rx_.data() + wire_rx_.avail());
            wire_rx_.consume(wire_rx_.avail());
        }

        owner_->untrack_fd(fd_);
        spec.client_fd = fd_;
        fd_ = -1;

        if (!reactor_->adopt_tcp(std::move(spec))) {
            if (spec.client_fd >= 0) ::close(spec.client_fd);
            if (spec.target_fd >= 0) ::close(spec.target_fd);
        }
        return true;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || fd_ < 0) return 0;
        if (initial_pos_ < initial_data_.size()) {
            const size_t n = std::min(capacity, initial_data_.size() - initial_pos_);
            std::memcpy(buffer, initial_data_.data() + initial_pos_, n);
            initial_pos_ += n;
            if (initial_pos_ == initial_data_.size()) std::vector<uint8_t>().swap(initial_data_);
            return n;
        }
        if (wire_rx_.pending_plain) return wire_rx_.drain(buffer, capacity);

        bool clean_eof = false;
        if (!wire_rx_.ensure(fd_, kSealedLenSize, clean_eof, &last_io_sec_,
                             kSteadyIdleTimeoutSec)) {
            return 0;
        }
        uint8_t len_plain[2];
        if (!up_->open_to(up_counter_, wire_rx_.data(), kSealedLenSize, nullptr, 0, len_plain)) {
            return 0;
        }
        wire_rx_.consume(kSealedLenSize);
        up_counter_ += 1;

        uint16_t chunk_len = static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
        if (chunk_len == 0 || (method_.is_classic() && (chunk_len & 0xC000u) != 0)) return 0;

        const size_t sealed_chunk_len = static_cast<size_t>(chunk_len) + kAeadTagLen;
        bool chunk_eof = false;
        if (!wire_rx_.ensure(fd_, sealed_chunk_len, chunk_eof, &last_io_sec_,
                             kSteadyIdleTimeoutSec)) {
            return 0;
        }

        const size_t n = wire_rx_.open_payload(*up_, up_counter_, chunk_len, buffer, capacity);
        if (n) ++up_counter_;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0 || fd_ < 0) return 0;
        const size_t limit = max_chunk(method_);
        size_t offset = 0;

        while (offset < length) {
            size_t batch_wire = 0;
            size_t batch_plain = 0;

            while (offset + batch_plain < length) {
                const size_t slice_len = std::min(length - (offset + batch_plain), limit);
                const size_t needed =
                    (!header_sent_ && batch_wire == 0)
                        ? (reply_salt_.size() + kMaxResponseOverhead + slice_len)
                        : (kSealedLenSize + slice_len + kAeadTagLen);
                if (batch_wire > 0 && batch_wire + needed > tx_buf_.capacity()) break;

                size_t rec_bytes = 0;
                if (!pack_record_into(tx_buf_.data() + batch_wire,
                                      data + offset + batch_plain, slice_len, rec_bytes)) {
                    return offset;
                }
                batch_wire += rec_bytes;
                batch_plain += slice_len;
            }

            if (!write_all(fd_, tx_buf_.data(), batch_wire)) return offset;
            last_io_sec_.store(now_steady_sec(), std::memory_order_relaxed);
            offset += batch_plain;
        }
        return length;
    }

    void close_write() override {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
    }

    void abort() override {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }

    void report_connect(bool) override {}

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (capacity == 0 || fd_ < 0) return 0;
        if (initial_pos_ < initial_data_.size() || wire_rx_.pending_plain) {
            return static_cast<int64_t>(read(buffer, capacity));
        }

        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        bool clean_eof = false;
        bool timed_out = false;
        if (!wire_rx_.ensure_until(fd_, kSealedLenSize, deadline, clean_eof, timed_out)) {
            return timed_out ? -1 : 0;
        }
        uint8_t len_plain[2];
        if (!up_->open_to(up_counter_, wire_rx_.data(), kSealedLenSize, nullptr, 0, len_plain)) {
            return 0;
        }
        uint16_t chunk_len = static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
        if (chunk_len == 0 || (method_.is_classic() && (chunk_len & 0xC000u) != 0)) {
            wire_rx_.consume(kSealedLenSize);
            up_counter_ += 1;
            return 0;
        }

        const size_t sealed_chunk_len = static_cast<size_t>(chunk_len) + kAeadTagLen;
        if (!wire_rx_.ensure_until(fd_, kSealedLenSize + sealed_chunk_len, deadline, clean_eof,
                                   timed_out)) {
            return timed_out ? -1 : 0;
        }

        wire_rx_.consume(kSealedLenSize);
        up_counter_ += 1;

        const size_t n = wire_rx_.open_payload(*up_, up_counter_, chunk_len, buffer, capacity);
        if (n) ++up_counter_;
        return static_cast<int64_t>(n);
    }

private:
    bool pack_record_into(uint8_t* dst, const uint8_t* data, size_t length, size_t& out_bytes) {
        if (!header_sent_) {
            header_sent_ = true;
            if (method_.is_classic()) {
                size_t out_pos = 0;
                std::memcpy(dst, reply_salt_.data(), reply_salt_.size());
                out_pos += reply_salt_.size();

                const uint8_t len_plain[2] = {static_cast<uint8_t>(length >> 8),
                                              static_cast<uint8_t>(length & 0xFF)};
                if (!down_->seal_to(0, len_plain, 2, nullptr, 0, dst + out_pos)) {
                    return false;
                }
                out_pos += kSealedLenSize;
                if (!down_->seal_to(1, data, length, nullptr, 0, dst + out_pos)) {
                    return false;
                }
                out_pos += length + kAeadTagLen;
                down_counter_ = 2;
                out_bytes = out_pos;
                return true;
            }

            uint8_t header_plain[1 + 8 + 32 + 2];
            size_t hp_len = 0;
            header_plain[hp_len++] = 1;  // StreamType::Server
            uint64_t stamp = now_timestamp();
            for (int i = 0; i < 8; ++i) {
                header_plain[hp_len++] = static_cast<uint8_t>(stamp >> (56 - i * 8));
            }
            std::memcpy(header_plain + hp_len, request_salt_.data(), request_salt_.size());
            hp_len += request_salt_.size();
            header_plain[hp_len++] = static_cast<uint8_t>(length >> 8);
            header_plain[hp_len++] = static_cast<uint8_t>(length & 0xFF);

            size_t out_pos = 0;
            std::memcpy(dst, reply_salt_.data(), reply_salt_.size());
            out_pos += reply_salt_.size();

            if (!down_->seal_to(0, header_plain, hp_len, nullptr, 0, dst + out_pos)) {
                return false;
            }
            out_pos += hp_len + kAeadTagLen;

            if (!down_->seal_to(1, data, length, nullptr, 0, dst + out_pos)) {
                return false;
            }
            out_pos += length + kAeadTagLen;
            down_counter_ = 2;
            out_bytes = out_pos;
            return true;
        }

        const uint8_t len_plain[2] = {static_cast<uint8_t>(length >> 8),
                                      static_cast<uint8_t>(length & 0xFF)};
        if (!down_->seal_to(down_counter_, len_plain, 2, nullptr, 0, dst)) {
            return false;
        }
        if (!down_->seal_to(down_counter_ + 1, data, length, nullptr, 0, dst + kSealedLenSize)) {
            return false;
        }
        down_counter_ += 2;
        out_bytes = kSealedLenSize + length + kAeadTagLen;
        return true;
    }

    int fd_;
    Method method_;
    std::vector<uint8_t> key_;
    std::vector<uint8_t> request_salt_, reply_salt_;
    std::optional<AeadCipher> up_, down_;
    uint64_t up_counter_{2};
    uint64_t down_counter_{0};
    bool header_sent_{false};
    AlignedRawBuf tx_buf_;
    WireRxBuffer wire_rx_;
    std::vector<uint8_t> initial_data_;
    size_t initial_pos_{0};
    std::atomic<int64_t> last_io_sec_{now_steady_sec()};
    Ss2022Inbound* owner_{nullptr};
    std::shared_ptr<ss_detail::SsRelayReactor> reactor_;
};

// ------------------------ Server UDP Session & Stream -----------------------

class Ss2022UdpTargetStream;

struct ClientUdpSession {
    uint64_t client_session_id{0};
    uint64_t server_session_id{0};
    std::shared_ptr<std::atomic<uint64_t>> server_packet_id{
        std::make_shared<std::atomic<uint64_t>>(0)};
    std::vector<uint8_t> user_key;
    std::shared_ptr<const XChaChaCipher> xchacha;
    std::string email;
    std::shared_ptr<ss_detail::CompactPeerAddr> peer{
        std::make_shared<ss_detail::CompactPeerAddr>()};

    std::mutex mutex;
    ReplayWindow replay;
    FlatHashMap<ss_detail::UdpTargetWireKey, std::shared_ptr<Ss2022UdpTargetStream>,
                ss_detail::UdpTargetWireKeyHash>
        targets;

    struct MruTarget {
        ss_detail::UdpTargetWireKey key;
        std::shared_ptr<Ss2022UdpTargetStream> stream;
    };
    MruTarget mru[2];

    std::shared_ptr<Ss2022UdpTargetStream> find_target_locked(const uint8_t* addr, size_t addr_len,
                                                              uint64_t addr_hash) {
        if (mru[0].stream && mru[0].key.equals_raw(addr, addr_len, addr_hash)) {
            return mru[0].stream;
        }
        if (mru[1].stream && mru[1].key.equals_raw(addr, addr_len, addr_hash)) {
            std::swap(mru[0], mru[1]);
            return mru[0].stream;
        }
        ss_detail::UdpTargetWireKey probe(addr, addr_len, addr_hash);
        if (auto* found = targets.find(probe)) {
            mru[1] = std::move(mru[0]);
            mru[0] = {std::move(probe), *found};
            return *found;
        }
        return nullptr;
    }

    void insert_target_locked(const ss_detail::UdpTargetWireKey& key,
                              std::shared_ptr<Ss2022UdpTargetStream> stream) {
        targets.insert_or_assign(key, stream);
        mru[1] = std::move(mru[0]);
        mru[0] = {key, std::move(stream)};
    }

    void erase_target_if_same_locked(const ss_detail::UdpTargetWireKey& key,
                                     const Ss2022UdpTargetStream* expected) {
        if (auto* cur = targets.find(key)) {
            if (cur->get() == expected) {
                for (auto& slot : mru) {
                    if (slot.stream.get() == expected) slot.stream.reset();
                }
                targets.erase(key);
            }
        }
    }

    void clear_targets_locked();
    void abort_targets();
};

class Ss2022UdpTargetStream : public InboundStream {
public:
    Ss2022UdpTargetStream() = default;

    void configure_native_adoption(const void* owner,
                                   std::shared_ptr<ss_detail::SsRelayReactor> reactor, int udp_fd,
                                   Method method, std::weak_ptr<ClientUdpSession> session,
                                   const uint8_t* reply_socks_addr, size_t reply_socks_addr_len,
                                   std::function<void()> on_retire) {
        owner_ = owner;
        reactor_ = std::move(reactor);
        udp_fd_ = udp_fd;
        method_ = method;
        session_ = std::move(session);
        if (reply_socks_addr != nullptr && reply_socks_addr_len > 0 &&
            reply_socks_addr_len <= sizeof(reply_socks_addr_)) {
            std::memcpy(reply_socks_addr_, reply_socks_addr, reply_socks_addr_len);
            reply_socks_addr_len_ = static_cast<uint16_t>(reply_socks_addr_len);
        }
        on_retire_ = std::move(on_retire);
    }

    bool is_adopted() const noexcept {
        return adopted_.load(std::memory_order_acquire);
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec, const uint8_t* initial_datagram,
                                 size_t initial_datagram_len) override {
        auto sess = session_.lock();
        if (target_fd < 0 || owner_ == nullptr || !reactor_ || !sess || udp_fd_ < 0 ||
            reply_socks_addr_len_ == 0) {
            return false;
        }
        if (!ss_detail::set_nonblocking_no_timeouts(target_fd, /*is_tcp=*/false)) {
            return false;
        }

        const int64_t now_sec = now_steady_sec();
        auto chan = std::make_shared<ss_detail::UdpAdoptedChannel>(target_fd, counters, now_sec);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) {
                const int fd = chan->detach_fd_for_close();
                if (fd >= 0) ::close(fd);
                if (on_retire_) on_retire_();
                return true;
            }
            if (initial_datagram != nullptr) {
                (void)chan->send_uplink(initial_datagram, initial_datagram_len, now_sec);
            }
            for (const auto& pkt : pending_) {
                (void)chan->send_uplink(pkt.data(), pkt.size(), now_sec);
            }
            pending_.clear();
            queued_bytes_ = 0;
            adopted_channel_ = chan;
            adopted_.store(true, std::memory_order_release);
            ready_.notify_all();
        }

        ss_detail::UdpAdoptSpec spec;
        spec.owner = owner_;
        spec.udp_fd = udp_fd_;
        spec.method = method_;
        spec.user_key = sess->user_key;
        spec.xchacha = sess->xchacha;
        spec.client_session_id = sess->client_session_id;
        spec.server_session_id = sess->server_session_id;
        spec.server_packet_id = sess->server_packet_id;
        spec.peer = sess->peer;
        std::memcpy(spec.socks_addr, reply_socks_addr_, reply_socks_addr_len_);
        spec.socks_addr_len = reply_socks_addr_len_;
        spec.channel = chan;
        spec.target_fd = target_fd;
        spec.idle_timeout_sec = idle_timeout_sec;
        spec.on_retire = on_retire_;

        if (!reactor_->adopt_udp(std::move(spec))) {
            const int fd = chan->detach_fd_for_close();
            if (fd >= 0) ::close(fd);
            if (on_retire_) on_retire_();
        }
        return true;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!capacity) return 0;
        if (pending_.empty() && !closed_) {
            waiting_ = {buffer, capacity};
            ready_.wait_for(lock, std::chrono::seconds(60),
                            [&] { return delivered_.has_value() || closed_; });
            waiting_ = {};
            if (delivered_) {
                const size_t n = *delivered_;
                delivered_.reset();
                return n;
            }
        }
        if (pending_.empty()) return 0;
        auto pkt = std::move(pending_.front());
        pending_.pop_front();
        queued_bytes_ -= pkt.size();
        lock.unlock();

        size_t n = std::min(capacity, pkt.size());
        if (n > 0) {
            std::memcpy(buffer, pkt.data(), n);
        }
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (on_reply_) on_reply_(data, length);
        return length;
    }

    // Returns false only if an adopted native UDP socket has already been retired,
    // allowing `handle_udp_packet` to immediately dial a replacement target.
    bool push(const uint8_t* data, size_t len, int64_t now_sec) {
        if (adopted_.load(std::memory_order_acquire)) {
            return adopted_channel_->send_uplink(data, len, now_sec);
        }
        if (len > kMaxUdpQueueBytes) return true;
        bool wake = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (adopted_.load(std::memory_order_relaxed)) {
                return adopted_channel_->send_uplink(data, len, now_sec);
            }
            if (closed_) return false;
            if (pending_.size() >= kMaxUdpQueuePackets || queued_bytes_ + len > kMaxUdpQueueBytes) {
                return true;
            }
            if (waiting_.data() && !delivered_) {
                const size_t n = std::min(waiting_.size(), len);
                if (n > 0 && data != nullptr) std::memcpy(waiting_.data(), data, n);
                delivered_ = n;
                wake = true;
            } else {
                if (len > 0 && data != nullptr) {
                    pending_.emplace_back(data, data + len);
                } else {
                    pending_.emplace_back();
                }
                queued_bytes_ += len;
            }
            if (wake) ready_.notify_all();
        }
        return true;
    }

    void abort() override {
        std::deque<std::vector<uint8_t>> drained;
        std::shared_ptr<ss_detail::UdpAdoptedChannel> chan;
        std::shared_ptr<ss_detail::SsRelayReactor> reactor;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            drained.swap(pending_);
            queued_bytes_ = 0;
            chan = adopted_channel_;
            reactor = reactor_;
            ready_.notify_all();
        }
        if (chan) {
            if (reactor) {
                reactor->retire_udp_channel(chan);
            } else {
                chan->active.store(false, std::memory_order_release);
            }
        }
    }

    void close_input() { abort(); }

    void set_reply(std::function<void(const uint8_t*, size_t)> fn) {
        on_reply_ = std::move(fn);
    }

    void report_connect(bool) override {}

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    std::span<uint8_t> waiting_;
    std::optional<size_t> delivered_;
    size_t queued_bytes_{0};
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;

    std::atomic<bool> adopted_{false};
    std::shared_ptr<ss_detail::UdpAdoptedChannel> adopted_channel_;
    const void* owner_{nullptr};
    std::shared_ptr<ss_detail::SsRelayReactor> reactor_;
    int udp_fd_{-1};
    Method method_{};
    std::weak_ptr<ClientUdpSession> session_;
    uint8_t reply_socks_addr_[MAX_ENCODED_SOCKS_ADDR_LEN]{};
    uint16_t reply_socks_addr_len_{0};
    std::function<void()> on_retire_;
};

void ClientUdpSession::clear_targets_locked() {
    mru[0].stream.reset();
    mru[1].stream.reset();
    targets.for_each([](const ss_detail::UdpTargetWireKey&,
                        std::shared_ptr<Ss2022UdpTargetStream>& stream) {
        if (stream) stream->abort();
    });
    targets.clear();
}

void ClientUdpSession::abort_targets() {
    std::vector<std::shared_ptr<Ss2022UdpTargetStream>> to_abort;
    {
        std::lock_guard<std::mutex> lock(mutex);
        mru[0].stream.reset();
        mru[1].stream.reset();
        to_abort.reserve(targets.size());
        targets.for_each([&](const ss_detail::UdpTargetWireKey&,
                             std::shared_ptr<Ss2022UdpTargetStream>& stream) {
            if (stream) to_abort.push_back(std::move(stream));
        });
        targets.clear();
    }
    for (auto& stream : to_abort) {
        stream->abort();
    }
}

// ------------------------ Landing Client Streams ----------------------------

class Ss2022TcpLandingStream : public InboundStream {
public:
    Ss2022TcpLandingStream(int fd, Method method, std::vector<uint8_t> user_key,
                           std::vector<uint8_t> request_salt, const uint8_t* up_subkey,
                           std::vector<uint8_t> pending_classic_addr = {})
        : fd_(fd),
          method_(method),
          user_key_(std::move(user_key)),
          request_salt_(std::move(request_salt)),
          up_counter_(pending_classic_addr.empty() ? 2 : 0),
          classic_header_sent_(pending_classic_addr.empty()),
          pending_classic_addr_(std::move(pending_classic_addr)),
          tx_buf_(std::max(kCoalescedTxBufCap,
                           32 + kSealedLenSize + max_chunk(method) + kAeadTagLen)),
          wire_rx_(method) {
        up_.emplace(method_.kind, up_subkey, method_.key_size);
    }

    ~Ss2022TcpLandingStream() override {
        abort();
        if (fd_ >= 0) ::close(fd_);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;

        if (!classic_header_sent_.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lock(header_mutex_);
            if (!classic_header_sent_ && !closing_) {
                tx_init_cv_.wait_for(lock, std::chrono::milliseconds(50),
                                     [this] { return classic_header_sent_ || closing_; });
                if (!classic_header_sent_ && !closing_) {
                    size_t unused = 0;
                    if (!flush_classic_header_locked(nullptr, 0, unused)) {
                        throw OpenError(OpenError::Kind::Transport);
                    }
                }
            }
            if (closing_) return 0;
        }

        for (;;) {
            if (wire_rx_.pending_plain) return wire_rx_.drain(buffer, capacity);

            if (!response_header_read_) {
                bool clean_eof = false;
                if (!wire_rx_.ensure(fd_, method_.salt_size, clean_eof)) {
                    if (clean_eof) return 0;
                    throw OpenError(OpenError::Kind::Transport);
                }

                // Reject reflected request salt (sing-shadowsocks 854fa8ee).
                if (request_salt_.size() == method_.salt_size &&
                    std::memcmp(wire_rx_.data(), request_salt_.data(), method_.salt_size) == 0) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                uint8_t subkey[32];
                if (!derive_session_subkey(method_, user_key_.data(), user_key_.size(),
                                           wire_rx_.data(), method_.salt_size, subkey)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                wire_rx_.consume(method_.salt_size);
                down_.emplace(method_.kind, subkey, method_.key_size);

                if (method_.is_classic()) {
                    down_counter_ = 0;
                    response_header_read_ = true;
                    continue;
                }

                const size_t resp_hdr_plain_len = 1 + 8 + method_.salt_size + 2;
                const size_t resp_hdr_sealed_len = resp_hdr_plain_len + kAeadTagLen;
                bool hdr_eof = false;
                if (!wire_rx_.ensure(fd_, resp_hdr_sealed_len, hdr_eof)) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                uint8_t hdr_plain[1 + 8 + 32 + 2];
                if (!down_->open_to(0, wire_rx_.data(), resp_hdr_sealed_len, nullptr, 0,
                                    hdr_plain)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                wire_rx_.consume(resp_hdr_sealed_len);

                if (hdr_plain[0] != 1) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                uint64_t stamp = 0;
                for (int i = 0; i < 8; ++i) stamp = (stamp << 8) | hdr_plain[1 + i];
                if (!timestamp_valid(stamp, now_timestamp())) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (std::memcmp(hdr_plain + 9, request_salt_.data(), request_salt_.size()) != 0) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                uint16_t first_len =
                    static_cast<uint16_t>((uint16_t(hdr_plain[9 + method_.salt_size]) << 8) |
                                          hdr_plain[10 + method_.salt_size]);
                const size_t sealed_first_len = static_cast<size_t>(first_len) + kAeadTagLen;
                bool first_eof = false;
                if (!wire_rx_.ensure(fd_, sealed_first_len, first_eof)) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                down_counter_ = 2;
                response_header_read_ = true;

                if (first_len == 0) {
                    if (!down_->open_to(1, wire_rx_.data(), kAeadTagLen, nullptr, 0, nullptr)) {
                        throw OpenError(OpenError::Kind::Transport);
                    }
                    wire_rx_.consume(kAeadTagLen);
                    continue;
                }

                const size_t n = wire_rx_.open_payload(*down_, 1, first_len, buffer, capacity);
                if (!n) throw OpenError(OpenError::Kind::Transport);
                return n;
            }

            bool clean_eof = false;
            if (!wire_rx_.ensure(fd_, kSealedLenSize, clean_eof)) {
                if (clean_eof) return 0;
                throw OpenError(OpenError::Kind::Transport);
            }
            uint8_t len_plain[2];
            if (!down_->open_to(down_counter_, wire_rx_.data(), kSealedLenSize, nullptr, 0,
                                len_plain)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            wire_rx_.consume(kSealedLenSize);
            down_counter_ += 1;

            uint16_t chunk_len =
                static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
            if (chunk_len == 0) return 0;
            if (method_.is_classic() && (chunk_len & 0xC000u) != 0) {
                throw OpenError(OpenError::Kind::Transport);
            }

            const size_t sealed_chunk_len = static_cast<size_t>(chunk_len) + kAeadTagLen;
            bool chunk_eof = false;
            if (!wire_rx_.ensure(fd_, sealed_chunk_len, chunk_eof)) {
                throw OpenError(OpenError::Kind::Transport);
            }

            const size_t n = wire_rx_.open_payload(*down_, down_counter_, chunk_len, buffer, capacity);
            if (!n) throw OpenError(OpenError::Kind::Transport);
            ++down_counter_;
            return n;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        std::unique_lock<std::mutex> lock(tx_mutex_);
        size_t offset = 0;
        if (!classic_header_sent_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> init(header_mutex_);
            if (closing_ || (!classic_header_sent_ &&
                             !flush_classic_header_locked(data, length, offset))) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }

        const size_t limit = max_chunk(method_);
        while (offset < length) {
            size_t batch_wire = 0;
            size_t batch_plain = 0;
            while (offset + batch_plain < length) {
                const size_t slice_len = std::min(length - (offset + batch_plain), limit);
                const size_t rec_wire = kSealedLenSize + slice_len + kAeadTagLen;
                if (batch_wire > 0 && batch_wire + rec_wire > tx_buf_.capacity()) break;

                uint8_t* dst = tx_buf_.data() + batch_wire;
                const uint8_t len_plain[2] = {static_cast<uint8_t>(slice_len >> 8),
                                              static_cast<uint8_t>(slice_len & 0xFF)};
                if (!up_->seal_to(up_counter_, len_plain, 2, nullptr, 0, dst) ||
                    !up_->seal_to(up_counter_ + 1, data + offset + batch_plain, slice_len,
                                  nullptr, 0, dst + kSealedLenSize)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                up_counter_ += 2;
                batch_wire += rec_wire;
                batch_plain += slice_len;
            }

            if (!write_all(fd_, tx_buf_.data(), batch_wire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            offset += batch_plain;
        }
        return length;
    }

    void close_write() override {
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            std::lock_guard<std::mutex> init(header_mutex_);
            if (!classic_header_sent_ && !closing_) {
                size_t unused = 0;
                (void)flush_classic_header_locked(nullptr, 0, unused);
            }
        }
        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
    }

    void abort() override {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        std::lock_guard<std::mutex> init(header_mutex_);
        closing_ = true;
        tx_init_cv_.notify_all();
    }

private:
    bool flush_classic_header_locked(const uint8_t* payload, size_t payload_len,
                                     size_t& payload_consumed) {
        const bool sent = send_classic_header(payload, payload_len, payload_consumed);
        if (sent) classic_header_sent_.store(true, std::memory_order_release);
        else closing_ = true;
        tx_init_cv_.notify_all();
        return sent;
    }

    bool send_classic_header(const uint8_t* payload, size_t payload_len, size_t& payload_consumed) {
        payload_consumed = 0;
        const size_t addr_len = pending_classic_addr_.size();
        const size_t take =
            (payload != nullptr && payload_len > 0 && addr_len < kClassicMaxChunk)
                ? std::min(payload_len, kClassicMaxChunk - addr_len)
                : 0;
        const size_t chunk0_len = addr_len + take;
        if (chunk0_len == 0 || chunk0_len > kClassicMaxChunk) return false;

        const uint8_t len_plain[2] = {static_cast<uint8_t>(chunk0_len >> 8),
                                      static_cast<uint8_t>(chunk0_len & 0xFF)};
        size_t wpos = 0;
        std::memcpy(tx_buf_.data(), request_salt_.data(), request_salt_.size());
        wpos += request_salt_.size();

        if (!up_->seal_to(0, len_plain, 2, nullptr, 0, tx_buf_.data() + wpos)) {
            return false;
        }
        wpos += kSealedLenSize;

        if (!up_->seal_pair_to(1, pending_classic_addr_.data(), addr_len, payload, take,
                               tx_buf_.data() + wpos)) {
            return false;
        }
        wpos += chunk0_len + kAeadTagLen;
        up_counter_ = 2;
        pending_classic_addr_.clear();
        payload_consumed = take;
        return write_all(fd_, tx_buf_.data(), wpos);
    }

    int fd_;
    Method method_;
    std::vector<uint8_t> user_key_;
    std::vector<uint8_t> request_salt_;
    std::mutex tx_mutex_;
    std::mutex header_mutex_;
    std::condition_variable tx_init_cv_;
    std::optional<AeadCipher> up_;
    std::optional<AeadCipher> down_;
    uint64_t up_counter_{2};
    uint64_t down_counter_{0};
    std::atomic<bool> classic_header_sent_{true};
    bool closing_{false};
    std::vector<uint8_t> pending_classic_addr_;
    bool response_header_read_{false};
    AlignedRawBuf tx_buf_;
    WireRxBuffer wire_rx_;

    std::atomic<int64_t> last_io_sec_{now_steady_sec()};
};

class Ss2022UdpLandingStream : public InboundStream {
public:
    Ss2022UdpLandingStream(int udp_fd, Method method, std::vector<uint8_t> user_key,
                           std::vector<std::vector<uint8_t>> identity_keys,
                           uint64_t client_session_id, Destination destination)
        : udp_fd_(udp_fd),
          method_(method),
          user_key_(std::move(user_key)),
          identity_keys_(std::move(identity_keys)),
          client_session_id_(client_session_id),
          destination_(std::move(destination)),
          rx_raw_(65'536),
          rx_scratch_(65'536),
          last_activity_sec_(now_steady_sec()) {
        if (method_.kind == CipherKind::ChaCha20Poly1305 && user_key_.size() == 32) {
            xchacha_.emplace(user_key_.data(), user_key_.size());
        }
        tx_wire_.reserve(2048);
    }

    ~Ss2022UdpLandingStream() override {
        closed_.store(true, std::memory_order_release);
        if (udp_fd_ >= 0) {
            ::shutdown(udp_fd_, SHUT_RDWR);
            ::close(udp_fd_);
        }
    }

    void close_write() override {
        closed_.store(true, std::memory_order_release);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        const XChaChaCipher* xc = xchacha_.has_value() ? &(*xchacha_) : nullptr;
        uint8_t* raw = rx_raw_.data();
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) return 0;
            if (now_steady_sec() - last_activity_sec_.load(std::memory_order_relaxed) >=
                kUdpIdleTimeoutSec) {
                return 0;
            }

            pollfd pfd{udp_fd_, POLLIN, 0};
            int pr = ::poll(&pfd, 1, kUdpPollSliceMs);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return 0;
            }
            if (pr == 0) continue;
            if ((pfd.revents & POLLNVAL) != 0) return 0;

            ssize_t n = ::recv(udp_fd_, raw, 65'535, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            if (n == 0) return 0;

            if (method_.is_classic()) {
                auto parsed = open_classic_udp_packet_raw(
                    method_, user_key_.data(), user_key_.size(), raw, static_cast<size_t>(n),
                    rx_scratch_.data(), rx_scratch_.capacity());
                if (!parsed.has_value()) continue;
                if (!classic_salt_replay_.check_and_insert(raw, method_.salt_size)) continue;
                last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
                size_t copy_len = std::min(capacity, parsed->payload_len);
                if (copy_len > 0) {
                    std::memcpy(buffer, parsed->payload, copy_len);
                }
                return copy_len;
            }

            auto parsed = open_udp_server_packet_view(
                method_, user_key_, xc, raw, static_cast<size_t>(n), rx_vec_scratch_);
            if (!parsed.has_value()) continue;
            if (parsed->client_session_id != client_session_id_) continue;
            if (!timestamp_valid(parsed->timestamp, now_timestamp())) continue;

            if (!server_replay_.accept(parsed->server_session_id, parsed->packet_id)) {
                continue;
            }

            last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
            size_t copy_len = std::min(capacity, parsed->payload_len);
            if (copy_len > 0) {
                std::memcpy(buffer, parsed->payload, copy_len);
            }
            return copy_len;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (method_.is_classic()) {
            if (!seal_classic_udp_packet(method_, user_key_, destination_.host, destination_.port,
                                         data, length, tx_wire_)) {
                throw OpenError(OpenError::Kind::Transport);
            }
        } else {
            uint64_t pkt_id = packet_id_.fetch_add(1, std::memory_order_relaxed);
            const XChaChaCipher* xc = xchacha_.has_value() ? &(*xchacha_) : nullptr;
            if (!seal_udp_client_packet_fast(method_, user_key_, xc, identity_keys_,
                                             client_session_id_, pkt_id, now_timestamp(),
                                             destination_.host, destination_.port, data, length,
                                             tx_wire_)) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }
        for (;;) {
            ssize_t n = ::send(udp_fd_, tx_wire_.data(), tx_wire_.size(), send_flags());
            if (n < 0) {
                if (errno == EINTR) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
            return length;
        }
    }

private:
    int udp_fd_;
    Method method_;
    std::vector<uint8_t> user_key_;
    std::vector<std::vector<uint8_t>> identity_keys_;
    std::optional<XChaChaCipher> xchacha_;
    uint64_t client_session_id_;
    Destination destination_;
    std::atomic<uint64_t> packet_id_{0};

    std::vector<uint8_t> tx_wire_;
    AlignedRawBuf rx_raw_;
    AlignedRawBuf rx_scratch_;
    std::vector<uint8_t> rx_vec_scratch_;
    DualSessionReplay server_replay_;
    SaltReplayFilter classic_salt_replay_;
    std::atomic<bool> closed_{false};
    std::atomic<int64_t> last_activity_sec_{0};
};

}  // namespace

struct Ss2022Inbound::AccountSnapshot {
    struct Entry {
        std::vector<uint8_t> key;
        std::string email;
        std::array<uint8_t, 16> hash{};
        std::shared_ptr<const XChaChaCipher> xchacha;
    };

    std::vector<uint8_t> server_key;
    std::array<uint8_t, 16> server_key_hash{};
    std::shared_ptr<const XChaChaCipher> server_xchacha;
    std::vector<Entry> entries;
    FlatHashMap<std::array<uint8_t, 16>, size_t, Hash16Hasher> index_by_hash;
};

struct Ss2022Inbound::UdpState {
    struct SessionKey {
        std::array<uint8_t, 16> user_hash{};
        uint64_t client_session_id{0};

        bool operator==(const SessionKey& o) const noexcept {
            return client_session_id == o.client_session_id && user_hash == o.user_hash;
        }
    };

    struct SessionKeyHash {
        size_t operator()(const SessionKey& k) const noexcept {
            uint64_t h0 = 0;
            std::memcpy(&h0, k.user_hash.data(), 8);
            uint64_t x = k.client_session_id ^ (h0 * 0x9E3779B97F4A7C15ULL);
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            return static_cast<size_t>(x ^ (x >> 31));
        }
    };

    struct MruSession {
        SessionKey key;
        std::shared_ptr<ClientUdpSession> session;
    };

    static constexpr auto kSessionRotateInterval = std::chrono::seconds(30);
    static constexpr auto kReplayRotateInterval = std::chrono::seconds(65);
    static constexpr size_t kMaxReplayPerGen = 65536;

    int udp_fd{-1};
    std::atomic<bool> stopping{false};
    std::mutex sessions_mutex;
    FlatHashMap<SessionKey, std::shared_ptr<ClientUdpSession>, SessionKeyHash> sessions_curr;
    FlatHashMap<SessionKey, std::shared_ptr<ClientUdpSession>, SessionKeyHash> sessions_prev;
    MruSession mru[2];
    std::chrono::steady_clock::time_point last_rotate{std::chrono::steady_clock::now()};

    // Sliding per-session replay state persists across 30s session cleanup / capacity
    // eviction so replayed packets remain rejected for the full +-30s (60s) SIP022 window.
    FlatHashMap<SessionKey, ReplayWindow, SessionKeyHash> replay_curr;
    FlatHashMap<SessionKey, ReplayWindow, SessionKeyHash> replay_prev;
    std::chrono::steady_clock::time_point last_replay_rotate{std::chrono::steady_clock::now()};

    void clear_mru_locked() noexcept {
        mru[0].session.reset();
        mru[1].session.reset();
    }

    void rotate_replay_if_needed_locked(std::chrono::steady_clock::time_point now_tp) {
        if (now_tp >= last_replay_rotate &&
            (now_tp - last_replay_rotate) >= kReplayRotateInterval * 2) {
            replay_curr.clear();
            replay_prev.clear();
            last_replay_rotate = now_tp;
        } else if ((now_tp >= last_replay_rotate &&
                    (now_tp - last_replay_rotate) >= kReplayRotateInterval) ||
                   replay_curr.size() >= kMaxReplayPerGen) {
            replay_prev = std::move(replay_curr);
            replay_curr.clear();
            last_replay_rotate = now_tp;
        }
    }

    void evict_map_into_locked(
        FlatHashMap<SessionKey, std::shared_ptr<ClientUdpSession>, SessionKeyHash>& smap,
        std::chrono::steady_clock::time_point now_tp, bool preserve_replay,
        std::vector<std::shared_ptr<ClientUdpSession>>& evicted_out) {
        if (smap.empty()) return;
        evicted_out.reserve(evicted_out.size() + smap.size());
        smap.for_each([&](const SessionKey& key, std::shared_ptr<ClientUdpSession>& sess) {
            if (!sess) return;
            if (preserve_replay && sess->replay.initialized) {
                rotate_replay_if_needed_locked(now_tp);
                replay_curr.insert_or_assign(key, sess->replay);
            }
            evicted_out.push_back(std::move(sess));
        });
        smap.clear();
    }

    void maybe_rotate_sessions_locked(
        std::chrono::steady_clock::time_point now_tp, bool allow_cap_rotate,
        std::vector<std::shared_ptr<ClientUdpSession>>& evicted_out) {
        rotate_replay_if_needed_locked(now_tp);
        if (now_tp >= last_rotate && (now_tp - last_rotate) >= kSessionRotateInterval * 2) {
            clear_mru_locked();
            evict_map_into_locked(sessions_prev, now_tp, /*preserve_replay=*/true, evicted_out);
            evict_map_into_locked(sessions_curr, now_tp, /*preserve_replay=*/true, evicted_out);
            last_rotate = now_tp;
        } else if ((now_tp >= last_rotate && (now_tp - last_rotate) >= kSessionRotateInterval) ||
                   (allow_cap_rotate && sessions_curr.size() >= kMaxUdpSessionsPerGen)) {
            clear_mru_locked();
            evict_map_into_locked(sessions_prev, now_tp, /*preserve_replay=*/true, evicted_out);
            sessions_prev = std::move(sessions_curr);
            sessions_curr.clear();
            last_rotate = now_tp;
        }
    }
};

Ss2022Inbound::Ss2022Inbound(std::string tag, Outbound& outbound, Stats& stats,
                             std::string method)
    : tag_(std::move(tag)),
      outbound_(outbound),
      stats_(stats),
      method_(std::move(method)),
      account_snapshot_(std::make_shared<AccountSnapshot>()),
      worker_pool_(std::make_unique<ss_detail::HandshakeWorkerPool>()) {
    if (auto parsed = parse_method(method_)) cipher_kind_ = *parsed;
}

Ss2022Inbound::~Ss2022Inbound() {
    stopping_.store(true, std::memory_order_release);
    stop_.signal();
    const int listener = listen_fd_.load();
    if (listener >= 0) ::shutdown(listener, SHUT_RDWR);
    if (udp_state_) {
        udp_state_->stopping.store(true, std::memory_order_release);
        if (udp_state_->udp_fd >= 0) ::shutdown(udp_state_->udp_fd, SHUT_RDWR);
    }

    // 1. Join listener and UDP receiver threads so no new workers can start.
    if (accept_thread_.joinable()) accept_thread_.join();
    if (listener >= 0) ::close(listener);
    if (udp_thread_.joinable()) udp_thread_.join();
    stop_.reset();

    // 2. Abort UDP target streams and wake in-progress TCP handshakes.
    if (udp_state_) {
        std::vector<std::shared_ptr<ClientUdpSession>> evicted;
        {
            std::lock_guard<std::mutex> lock(udp_state_->sessions_mutex);
            udp_state_->clear_mru_locked();
            const auto now_tp = std::chrono::steady_clock::now();
            udp_state_->evict_map_into_locked(udp_state_->sessions_prev, now_tp,
                                              /*preserve_replay=*/false, evicted);
            udp_state_->evict_map_into_locked(udp_state_->sessions_curr, now_tp,
                                              /*preserve_replay=*/false, evicted);
            udp_state_->replay_curr.clear();
            udp_state_->replay_prev.clear();
        }
        for (auto& sess : evicted) {
            if (sess) sess->abort_targets();
        }
    }

    {
        std::unique_lock<std::mutex> lock(conn_mutex_);
        for (int fd : active_fds_) {
            ::shutdown(fd, SHUT_RDWR);
        }
        conn_cv_.wait(lock, [this] { return active_workers_ == 0; });
    }
    if (worker_pool_) worker_pool_->shutdown();

    // 3. Synchronously close all reactor-adopted TCP & UDP descriptors for this inbound
    //    before closing `udp_fd` and releasing the reactor reference.
    if (reactor_) {
        reactor_->close_owner_sync(this);
    }
    if (udp_state_ && udp_state_->udp_fd >= 0) {
        ::close(udp_state_->udp_fd);
        udp_state_->udp_fd = -1;
    }
    reactor_.reset();
}

void Ss2022Inbound::untrack_fd(int fd) {
    std::lock_guard<std::mutex> lock(conn_mutex_);
    active_fds_.erase(fd);
}

std::shared_ptr<const Ss2022Inbound::AccountSnapshot> Ss2022Inbound::load_snapshot() {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    return account_snapshot_;
}

void Ss2022Inbound::rebuild_snapshot_locked() {
    auto snap = std::make_shared<AccountSnapshot>();
    snap->server_key = server_key_;
    if (!server_key_.empty()) {
        identity_hash16(server_key_.data(), server_key_.size(), snap->server_key_hash.data());
    }
    if (cipher_kind_.kind == CipherKind::ChaCha20Poly1305 && server_key_.size() == 32) {
        snap->server_xchacha =
            std::make_shared<XChaChaCipher>(server_key_.data(), server_key_.size());
    }
    snap->entries.reserve(accounts_.size());
    for (const auto& [key, email] : accounts_) {
        AccountSnapshot::Entry entry;
        entry.key = key;
        entry.email = email;
        identity_hash16(key.data(), key.size(), entry.hash.data());
        if (cipher_kind_.kind == CipherKind::ChaCha20Poly1305 && key.size() == 32) {
            entry.xchacha = std::make_shared<XChaChaCipher>(key.data(), key.size());
        }
        size_t idx = snap->entries.size();
        snap->index_by_hash.insert_or_assign(entry.hash, idx);
        snap->entries.push_back(std::move(entry));
    }
    account_snapshot_ = std::move(snap);
    snapshot_epoch_.fetch_add(1, std::memory_order_release);
}

bool Ss2022Inbound::set_server_key(const std::string& key_text) {
    if (cipher_kind_.key_size == 0) return false;
    std::vector<uint8_t> parsed;
    std::vector<std::vector<uint8_t>> unused_id;
    if (!parse_password_keys(cipher_kind_, key_text, parsed, unused_id)) return false;
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    server_key_ = std::move(parsed);
    rebuild_snapshot_locked();
    return true;
}

bool Ss2022Inbound::listen(const std::string& address, uint16_t port) {
    return listen(address, port, Transport::Tcp);
}

bool Ss2022Inbound::listen_udp(const std::string& address, uint16_t port) {
    return listen(address, port, Transport::Udp);
}

bool Ss2022Inbound::listen(const std::string& address, uint16_t port, Transport transport) {
    if (!parse_method(method_).has_value()) return false;

    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_ip_sockaddr(address, port, ss, ss_len, family)) return false;

    const bool tcp = transport == Transport::Tcp;
    if (tcp ? listen_fd_ >= 0 : udp_state_ != nullptr) return false;

    auto state = tcp ? nullptr : std::make_shared<UdpState>();
    const int fd = ::socket(family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0) return false;
    if (!tcp) {
        set_socket_nosigpipe(fd, /*tcp=*/false);
        tune_udp_socket_buffers(fd);
    }
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if ((family == AF_INET6 &&
         ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) ||
        ::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        (tcp && (::listen(fd, 128) < 0 || !prepare_listener(fd))) || !stop_.open()) {
        ::close(fd);
        return false;
    }
    const bool acquired_reactor_here = (reactor_ == nullptr);
    try {
        if (before_thread_start_) before_thread_start_();
        if (!reactor_) {
            reactor_ = ss_detail::SsRelayReactor::acquire();
        }
        if (tcp) {
            listen_fd_ = fd;
            accept_thread_ = std::thread([this] { serve(); });
        } else {
            state->udp_fd = fd;
            udp_state_ = std::move(state);
            udp_thread_ = std::thread([this] { serve_udp(); });
        }
    } catch (...) {
        if (tcp) listen_fd_ = -1;
        else udp_state_.reset();
        if (acquired_reactor_here) reactor_.reset();
        ::close(fd);
        if (!accept_thread_.joinable() && !udp_thread_.joinable()) stop_.reset();
        return false;
    }
    return true;
}

uint16_t Ss2022Inbound::bound_port() const {
    if (listen_fd_ >= 0) return socket_bound_port(listen_fd_);
    if (udp_state_ && udp_state_->udp_fd >= 0) return socket_bound_port(udp_state_->udp_fd);
    return 0;
}

bool Ss2022Inbound::add_user(const Ss2022Account& account) {
    if (cipher_kind_.key_size == 0) return false;

    std::vector<uint8_t> user_key;
    std::vector<std::vector<uint8_t>> id_keys;
    if (!parse_password_keys(cipher_kind_, account.key_hex, user_key, id_keys)) {
        return false;
    }

    std::array<uint8_t, 16> uhash{};
    identity_hash16(user_key.data(), user_key.size(), uhash.data());

    std::lock_guard<std::mutex> lock(accounts_mutex_);
    if (auto existing = accounts_.find(user_key);
        existing != accounts_.end() && existing->second != account.email) {
        return false;
    }
    if (auto existing_hash = by_hash_.find(uhash);
        existing_hash != by_hash_.end() && existing_hash->second.second != account.email) {
        return false;
    }
    if (!id_keys.empty() && server_key_.empty()) {
        server_key_ = id_keys.front();
    }
    for (auto it = accounts_.begin(); it != accounts_.end();) {
        it = (it->second == account.email) ? accounts_.erase(it) : std::next(it);
    }
    for (auto it = by_hash_.begin(); it != by_hash_.end();) {
        it = (it->second.second == account.email) ? by_hash_.erase(it) : std::next(it);
    }
    accounts_[user_key] = account.email;
    by_hash_[uhash] = {user_key, account.email};
    rebuild_snapshot_locked();
    return true;
}

void Ss2022Inbound::set_classic_drain_timeout_ms_for_test(int timeout_ms) {
    classic_drain_timeout_ms_.store(std::max(50, timeout_ms), std::memory_order_release);
}

void Ss2022Inbound::evict_udp_sessions_for_test() {
    auto state = udp_state_;
    if (!state) return;
    std::vector<std::shared_ptr<ClientUdpSession>> evicted;
    {
        std::lock_guard<std::mutex> lock(state->sessions_mutex);
        state->clear_mru_locked();
        const auto now_tp = std::chrono::steady_clock::now();
        state->evict_map_into_locked(state->sessions_prev, now_tp, /*preserve_replay=*/true,
                                     evicted);
        state->evict_map_into_locked(state->sessions_curr, now_tp, /*preserve_replay=*/true,
                                     evicted);
        state->last_rotate = now_tp;
    }
    for (auto& sess : evicted) {
        if (sess) sess->abort_targets();
    }
}

bool Ss2022Inbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    bool removed = false;
    for (auto it = accounts_.begin(); it != accounts_.end();) {
        if (it->second == email) {
            it = accounts_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    for (auto it = by_hash_.begin(); it != by_hash_.end();) {
        if (it->second.second == email) {
            it = by_hash_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    if (removed) rebuild_snapshot_locked();
    return removed;
}

template <typename Fn>
bool Ss2022Inbound::start_worker(int fd, Fn&& task) {
    std::lock_guard<std::mutex> lock(conn_mutex_);
    if (stopping_.load(std::memory_order_acquire)) return false;
    bool tracked_fd = false;
    bool counted_worker = false;
    try {
        if (fd >= 0) {
            active_fds_.insert(fd);
            tracked_fd = true;
        }
        if (before_thread_start_) before_thread_start_();
        ++active_workers_;
        counted_worker = true;
        auto wrapped = [this, task = std::forward<Fn>(task)]() mutable {
            struct DoneGuard {
                Ss2022Inbound* self;
                ~DoneGuard() {
                    std::lock_guard<std::mutex> done(self->conn_mutex_);
                    --self->active_workers_;
                    self->conn_cv_.notify_all();
                }
            } guard{this};
            task();
        };
        if (worker_pool_) {
            if (!worker_pool_->dispatch(std::move(wrapped))) {
                --active_workers_;
                if (active_workers_ == 0) conn_cv_.notify_all();
                if (tracked_fd) active_fds_.erase(fd);
                return false;
            }
        } else {
            spawn_detached_worker(std::move(wrapped));
        }
    } catch (...) {
        if (counted_worker) {
            --active_workers_;
            if (active_workers_ == 0) conn_cv_.notify_all();
        }
        if (tracked_fd) active_fds_.erase(fd);
        return false;
    }
    return true;
}

void Ss2022Inbound::serve() {
    const int listener = listen_fd_.load();
    while (!stopping_.load(std::memory_order_acquire)) {
        int fd = accept_client(listener, stop_);
        if (fd < 0) break;
        set_socket_nosigpipe(fd, /*tcp=*/true);
        if (!start_worker(fd, [this, fd] { handle_connection(fd); })) ::close(fd);
    }
}

void Ss2022Inbound::handle_connection(int fd) {
    auto abort_untracked = [this, fd]() {
        struct linger lg{};
        lg.l_onoff = 1;
        lg.l_linger = 0;
        ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        untrack_fd(fd);
        ::close(fd);
    };

    set_socket_timeouts(fd, kHandshakeTimeoutMs);
    const auto hs_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeTimeoutMs);

    const size_t salt_size = cipher_kind_.salt_size;

    if (cipher_kind_.is_classic()) {
        const int classic_timeout_ms = classic_drain_timeout_ms_.load(std::memory_order_acquire);
        set_socket_timeouts(fd, classic_timeout_ms);
        const auto classic_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(classic_timeout_ms);

        auto drain_and_close = [this, fd, classic_deadline]() {
            uint8_t sink[2048];
            while (!stopping_.load(std::memory_order_acquire)) {
                auto now = std::chrono::steady_clock::now();
                if (now >= classic_deadline) break;
                int rem_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(classic_deadline - now)
                        .count());
                int wait_ms = std::min(rem_ms, 100);
                if (wait_ms <= 0) wait_ms = 1;
                pollfd pfd{fd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, wait_ms);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (pr == 0) continue;
                ssize_t n = ::recv(fd, sink, sizeof(sink), 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n == 0) break;
            }
            untrack_fd(fd);
            ::close(fd);
        };

        std::vector<uint8_t> init_buf;
        init_buf.reserve(2048);
        if (!read_into_until(fd, init_buf, salt_size + kSealedLenSize, classic_deadline)) {
            drain_and_close();
            return;
        }

        std::vector<uint8_t> salt(init_buf.begin(),
                                  init_buf.begin() + static_cast<std::ptrdiff_t>(salt_size));

        auto snap = load_snapshot();

        const std::vector<uint8_t>* matched_key = nullptr;
        std::string matched_email;
        uint8_t matched_subkey[32]{};
        uint16_t chunk0_len = 0;

        auto try_classic_key = [&](const std::vector<uint8_t>& candidate_key,
                                   const std::string& email) -> bool {
            uint8_t subkey[32];
            if (!derive_classic_subkey(candidate_key.data(), candidate_key.size(), salt.data(),
                                       salt.size(), subkey)) {
                return false;
            }
            AeadCipher attempt(cipher_kind_.kind, subkey, candidate_key.size());
            uint8_t len_plain[2];
            if (!attempt.open_to(0, init_buf.data() + salt_size, kSealedLenSize, nullptr, 0,
                                 len_plain)) {
                return false;
            }
            uint16_t len = static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
            if (len == 0 || (len & 0xC000u) != 0) return false;
            matched_key = &candidate_key;
            matched_email = email;
            std::memcpy(matched_subkey, subkey, candidate_key.size());
            chunk0_len = len;
            return true;
        };

        for (const auto& entry : snap->entries) {
            if (try_classic_key(entry.key, entry.email)) break;
        }
        if (matched_key == nullptr && snap->entries.empty() && !snap->server_key.empty()) {
            (void)try_classic_key(snap->server_key, "ss");
        }
        if (matched_key == nullptr) {
            drain_and_close();
            return;
        }

        size_t pos = salt_size + kSealedLenSize;
        const size_t chunk0_sealed = static_cast<size_t>(chunk0_len) + kAeadTagLen;
        if (!read_into_until(fd, init_buf, pos + chunk0_sealed, classic_deadline)) {
            drain_and_close();
            return;
        }

        AeadCipher request_cipher(cipher_kind_.kind, matched_subkey, matched_key->size());
        std::vector<uint8_t> plain_buf(chunk0_len);
        if (!request_cipher.open_to(1, init_buf.data() + pos, chunk0_sealed, nullptr, 0,
                                    plain_buf.data())) {
            drain_and_close();
            return;
        }
        pos += chunk0_sealed;
        uint64_t up_counter = 2;

        {
            std::lock_guard<std::mutex> lock(tcp_replay_mutex_);
            if (!classic_tcp_salt_filter_.check_and_insert(salt)) {
                drain_and_close();
                return;
            }
        }

        std::string dst_host;
        uint16_t dst_port = 0;
        size_t addr_consumed = 0;
        for (;;) {
            size_t at = 0;
            if (decode_socks_address(plain_buf.data(), plain_buf.size(), at, dst_host, dst_port)) {
                addr_consumed = at;
                break;
            }
            if (!plain_buf.empty()) {
                uint8_t atyp = plain_buf[0];
                if (atyp != 0x01 && atyp != 0x03 && atyp != 0x04) {
                    drain_and_close();
                    return;
                }
                if (atyp == 0x01 && plain_buf.size() >= 7) {
                    drain_and_close();
                    return;
                }
                if (atyp == 0x04 && plain_buf.size() >= 19) {
                    drain_and_close();
                    return;
                }
                if (atyp == 0x03 && plain_buf.size() >= 2 &&
                    plain_buf.size() >= static_cast<size_t>(2 + plain_buf[1] + 2)) {
                    drain_and_close();
                    return;
                }
            }
            if (plain_buf.size() > 512) {
                drain_and_close();
                return;
            }
            if (!read_into_until(fd, init_buf, pos + kSealedLenSize, classic_deadline)) {
                drain_and_close();
                return;
            }
            uint8_t next_len_plain[2];
            if (!request_cipher.open_to(up_counter, init_buf.data() + pos, kSealedLenSize, nullptr,
                                        0, next_len_plain)) {
                drain_and_close();
                return;
            }
            pos += kSealedLenSize;
            up_counter += 1;
            uint16_t next_len = static_cast<uint16_t>((uint16_t(next_len_plain[0]) << 8) |
                                                      next_len_plain[1]);
            if (next_len == 0 || (next_len & 0xC000u) != 0) {
                drain_and_close();
                return;
            }
            size_t next_sealed = static_cast<size_t>(next_len) + kAeadTagLen;
            if (!read_into_until(fd, init_buf, pos + next_sealed, classic_deadline)) {
                drain_and_close();
                return;
            }
            size_t old_sz = plain_buf.size();
            plain_buf.resize(old_sz + next_len);
            if (!request_cipher.open_to(up_counter, init_buf.data() + pos, next_sealed, nullptr, 0,
                                        plain_buf.data() + old_sz)) {
                drain_and_close();
                return;
            }
            pos += next_sealed;
            up_counter += 1;
        }

        std::vector<uint8_t> initial_data(
            plain_buf.begin() + static_cast<std::ptrdiff_t>(addr_consumed), plain_buf.end());

        std::vector<uint8_t> reply_salt(salt_size);
        for (int tries = 0; tries < 4; ++tries) {
            fast_random_bytes(reply_salt.data(), reply_salt.size());
            if (reply_salt != salt) break;
        }
        if (reply_salt == salt) {
            drain_and_close();
            return;
        }

        set_tcp_socket_timeouts(fd, kSteadyRecvSliceMs, kSteadyIdleTimeoutMs);

        const uint8_t* leftover_ptr =
            (init_buf.size() > pos) ? (init_buf.data() + pos) : nullptr;
        const size_t leftover_len = (init_buf.size() > pos) ? (init_buf.size() - pos) : 0;

        auto stream = std::make_shared<Ss2022Stream>(fd, cipher_kind_, *matched_key,
                                                     std::move(salt), std::move(reply_salt),
                                                     std::move(initial_data), leftover_ptr,
                                                     leftover_len, up_counter, this, reactor_);
        Handoff flow{tag_, std::move(matched_email),
                     Destination{dst_host, dst_port, Transport::Tcp}, stream};
        outbound_.dispatch_node(std::move(flow), stats_);
        return;
    }

    constexpr size_t kHeaderPlainLen = 1 + 8 + 2;
    constexpr size_t kSealedHeaderLen = kHeaderPlainLen + kAeadTagLen;

    auto snap = load_snapshot();
    // In SIP022 AES-128/256-GCM multi-user mode (when `serverKey` is configured or
    // multiple users are registered), EIH authenticated under `iPSK` is mandatory:
    // never fall back to an O(N) non-EIH `uPSK` scan or direct `iPSK` trial.
    const bool require_eih =
        cipher_kind_.supports_eih && (!snap->server_key.empty() || snap->entries.size() != 1);
    const size_t min_header_bytes =
        salt_size + (require_eih ? 16 : 0) + kSealedHeaderLen;

    std::vector<uint8_t> init_buf;
    init_buf.reserve(2048);
    if (!read_into_until(fd, init_buf, min_header_bytes, hs_deadline)) {
        abort_untracked();
        return;
    }

    std::vector<uint8_t> salt(init_buf.begin(),
                              init_buf.begin() + static_cast<std::ptrdiff_t>(salt_size));

    uint8_t plain[kHeaderPlainLen];
    const std::vector<uint8_t>* matched_key = nullptr;
    std::string matched_email;
    size_t header_end = min_header_bytes;

    if (require_eih) {
        if (!snap->server_key.empty() && !snap->index_by_hash.empty()) {
            uint8_t id_subkey[32];
            derive_identity_subkey(snap->server_key.data(), snap->server_key.size(), salt.data(),
                                   salt.size(), id_subkey);
            std::array<uint8_t, 16> user_hash{};
            if (aes_ecb_decrypt_block(id_subkey, cipher_kind_.key_size,
                                      init_buf.data() + salt_size, user_hash.data())) {
                if (const size_t* idx_ptr = snap->index_by_hash.find(user_hash)) {
                    const auto& entry = snap->entries[*idx_ptr];
                    uint8_t subkey[32];
                    derive_subkey(entry.key.data(), entry.key.size(), salt.data(), salt.size(),
                                  subkey);
                    AeadCipher attempt(cipher_kind_.kind, subkey, entry.key.size());
                    if (attempt.open_to(0, init_buf.data() + salt_size + 16, kSealedHeaderLen,
                                        nullptr, 0, plain)) {
                        matched_key = &entry.key;
                        matched_email = entry.email;
                    }
                }
            }
        }
    } else {
        uint8_t subkey[32];
        const uint8_t* sealed_hdr = init_buf.data() + salt_size;
        for (const auto& entry : snap->entries) {
            derive_subkey(entry.key.data(), entry.key.size(), salt.data(), salt.size(), subkey);
            AeadCipher attempt(cipher_kind_.kind, subkey, entry.key.size());
            if (attempt.open_to(0, sealed_hdr, kSealedHeaderLen, nullptr, 0, plain)) {
                matched_key = &entry.key;
                matched_email = entry.email;
                break;
            }
        }
        if (matched_key == nullptr && snap->entries.empty() && !snap->server_key.empty()) {
            derive_subkey(snap->server_key.data(), snap->server_key.size(), salt.data(),
                          salt.size(), subkey);
            AeadCipher attempt(cipher_kind_.kind, subkey, snap->server_key.size());
            if (attempt.open_to(0, sealed_hdr, kSealedHeaderLen, nullptr, 0, plain)) {
                matched_key = &snap->server_key;
                matched_email = "ss2022";
            }
        }
    }

    if (matched_key == nullptr) {
        abort_untracked();
        return;
    }

    auto header = parse_header_start(plain, sizeof(plain));
    if (!header.has_value() || !timestamp_valid(header->timestamp, now_timestamp())) {
        abort_untracked();
        return;
    }

    {
        std::lock_guard<std::mutex> lock(tcp_replay_mutex_);
        if (!tcp_salt_filter_.check_and_insert(salt)) {
            abort_untracked();
            return;
        }
    }

    if (header->length == 0) {
        abort_untracked();
        return;
    }
    const size_t first_plain_len = header->length;
    const size_t first_sealed_len = first_plain_len + kAeadTagLen;
    const size_t first_chunk_end = header_end + first_sealed_len;
    if (!read_into_until(fd, init_buf, first_chunk_end, hs_deadline)) {
        abort_untracked();
        return;
    }

    std::vector<uint8_t> first_plain(first_plain_len);
    {
        uint8_t subkey[32];
        derive_subkey(matched_key->data(), matched_key->size(), salt.data(), salt.size(), subkey);
        AeadCipher request_cipher(cipher_kind_.kind, subkey, matched_key->size());
        if (!request_cipher.open_to(1, init_buf.data() + header_end, first_sealed_len, nullptr, 0,
                                    first_plain.data())) {
            abort_untracked();
            return;
        }
    }
    auto request = parse_request(first_plain.data(), first_plain_len);
    if (!request.has_value()) {
        abort_untracked();
        return;
    }

    std::vector<uint8_t> reply_salt(salt_size);
    for (int tries = 0; tries < 4; ++tries) {
        fast_random_bytes(reply_salt.data(), reply_salt.size());
        if (reply_salt != salt) break;
    }
    if (reply_salt == salt) {
        abort_untracked();
        return;
    }

    set_tcp_socket_timeouts(fd, kSteadyRecvSliceMs, kSteadyIdleTimeoutMs);

    const uint8_t* leftover_ptr =
        (init_buf.size() > first_chunk_end) ? (init_buf.data() + first_chunk_end) : nullptr;
    const size_t leftover_len =
        (init_buf.size() > first_chunk_end) ? (init_buf.size() - first_chunk_end) : 0;

    auto stream = std::make_shared<Ss2022Stream>(fd, cipher_kind_, *matched_key, std::move(salt),
                                                 std::move(reply_salt),
                                                 std::move(request->initial_data), leftover_ptr,
                                                 leftover_len, /*initial_up_counter=*/2, this,
                                                 reactor_);

    Handoff flow{tag_, std::move(matched_email),
                 Destination{request->host, request->port, Transport::Tcp}, stream};
    outbound_.dispatch_node(std::move(flow), stats_);
}

void Ss2022Inbound::serve_udp() {
    auto state = udp_state_;
    if (!state) return;

    AlignedRawBuf scratch(65'536);
    uint64_t cached_epoch = 0;
    std::shared_ptr<const AccountSnapshot> cached_snap;
    std::array<uint32_t, 256> peer_user_hints{};

#if defined(__linux__)
    constexpr int kBatch = 64;
    constexpr size_t kSlotStride = 65'536;
    AlignedRawBuf batch_slab(kBatch * kSlotStride);
    std::vector<sockaddr_storage> addrs(kBatch);
    std::vector<iovec> iovs(kBatch);
    std::vector<mmsghdr> msgs(kBatch);
    for (int i = 0; i < kBatch; ++i) {
        iovs[i].iov_base = batch_slab.data() + static_cast<size_t>(i) * kSlotStride;
        iovs[i].iov_len = 65'535;
        std::memset(&msgs[i], 0, sizeof(mmsghdr));
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
#else
    AlignedRawBuf rx_buf(65'536);
#endif

    int64_t last_idle_sweep_sec = now_steady_sec();
    auto maybe_run_maintenance = [&](int64_t now_sec) {
        if (now_sec - last_idle_sweep_sec < 15) return;
        last_idle_sweep_sec = now_sec;
        const auto now_tp = std::chrono::steady_clock::now();
        std::vector<std::shared_ptr<ClientUdpSession>> evicted;
        {
            std::lock_guard<std::mutex> lock(state->sessions_mutex);
            state->maybe_rotate_sessions_locked(now_tp, /*allow_cap_rotate=*/false, evicted);
        }
        for (auto& sess : evicted) {
            if (sess) sess->abort_targets();
        }
        if (cipher_kind_.is_classic()) {
            std::lock_guard<std::mutex> rlock(udp_replay_mutex_);
            udp_salt_filter_.prune_idle(now_tp);
        }
    };

    while (!stopping_.load(std::memory_order_acquire) &&
           !state->stopping.load(std::memory_order_acquire)) {
        const int ufd = state->udp_fd;
        if (ufd < 0) break;
        pollfd fds[] = {{ufd, POLLIN, 0}, {stop_.fd(), POLLIN, 0}};
        int pr = ::poll(fds, 2, 200);
        if (pr > 0 && (fds[1].revents || stopping_.load(std::memory_order_acquire))) break;
        if (pr < 0) {
            if (errno == EINTR) continue;
            if (stopping_.load(std::memory_order_acquire) ||
                state->stopping.load(std::memory_order_acquire)) {
                break;
            }
            continue;
        }
        if (pr == 0) {
            maybe_run_maintenance(now_steady_sec());
            continue;
        }

        const uint64_t ep = snapshot_epoch_.load(std::memory_order_acquire);
        if (ep != cached_epoch || !cached_snap) [[unlikely]] {
            cached_snap = load_snapshot();
            cached_epoch = ep;
        }

        // Drain up to 4 rounds * 64 packets per poll wakeup while traffic is queued.
        for (int round = 0; round < 4; ++round) {
            const auto batch_tp = std::chrono::steady_clock::now();
            const int64_t batch_steady_sec =
                std::chrono::duration_cast<std::chrono::seconds>(batch_tp.time_since_epoch())
                    .count();
            const uint64_t batch_wall_sec = now_timestamp();

#if defined(__linux__)
            const int got = ::recvmmsg(ufd, msgs.data(), kBatch, MSG_DONTWAIT, nullptr);
            if (got <= 0) break;
            for (int i = 0; i < got; ++i) {
                const uint32_t flen = msgs[i].msg_hdr.msg_namelen;
                const size_t plen = msgs[i].msg_len;
                msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
                msgs[i].msg_hdr.msg_flags = 0;
                if (plen > 0) {
                    handle_udp_packet(static_cast<const uint8_t*>(iovs[i].iov_base), plen,
                                      addrs[i], flen, scratch.data(), scratch.capacity(),
                                      *cached_snap, batch_tp, batch_steady_sec, batch_wall_sec,
                                      peer_user_hints);
                }
            }
            if (got < kBatch) break;
#else
            int got = 0;
            for (; got < 64; ++got) {
                sockaddr_storage from{};
                socklen_t from_len = sizeof(from);
                const ssize_t n = ::recvfrom(ufd, rx_buf.data(), 65'535, MSG_DONTWAIT,
                                             reinterpret_cast<sockaddr*>(&from), &from_len);
                if (n <= 0) break;
                handle_udp_packet(rx_buf.data(), static_cast<size_t>(n), from,
                                  static_cast<uint32_t>(from_len), scratch.data(),
                                  scratch.capacity(), *cached_snap, batch_tp, batch_steady_sec,
                                  batch_wall_sec, peer_user_hints);
            }
            if (got < 64) break;
#endif
            if (stopping_.load(std::memory_order_relaxed) ||
                state->stopping.load(std::memory_order_relaxed)) {
                break;
            }
        }
        maybe_run_maintenance(now_steady_sec());
    }
}

void Ss2022Inbound::handle_udp_packet(const uint8_t* data, size_t length,
                                      const sockaddr_storage& from, uint32_t from_len,
                                      uint8_t* scratch, size_t scratch_cap,
                                      const AccountSnapshot& snap,
                                      std::chrono::steady_clock::time_point batch_tp,
                                      int64_t batch_steady_sec, uint64_t batch_wall_sec,
                                      std::array<uint32_t, 256>& peer_user_hints) {
    auto state = udp_state_;
    if (!state || state->stopping.load(std::memory_order_relaxed)) return;

    std::optional<UdpRawClientPacketView> parsed;
    const std::vector<uint8_t>* matched_key = nullptr;
    std::array<uint8_t, 16> matched_user_hash{};
    std::shared_ptr<const XChaChaCipher> matched_xchacha;
    const std::string* matched_email_ptr = nullptr;
    static const std::string kDefaultEmail = "ss2022";

    const uint64_t peer_hash = hash_sockaddr(from);
    const size_t hint_slot = static_cast<size_t>(peer_hash) & 255u;

    // 1. Classic Shadowsocks AEAD UDP.
    if (cipher_kind_.is_classic()) {
        const size_t n_entries = snap.entries.size();
        if (n_entries > 0) {
            const uint32_t hinted = peer_user_hints[hint_slot];
            if (hinted < n_entries) {
                const auto& e = snap.entries[hinted];
                if (auto p = open_classic_udp_packet_raw(cipher_kind_, e.key.data(), e.key.size(),
                                                         data, length, scratch, scratch_cap)) {
                    parsed = *p;
                    matched_key = &e.key;
                    matched_user_hash = e.hash;
                    matched_email_ptr = &e.email;
                }
            }
            if (!parsed.has_value()) {
                for (size_t idx = 0; idx < n_entries; ++idx) {
                    if (idx == hinted) continue;
                    const auto& e = snap.entries[idx];
                    if (auto p = open_classic_udp_packet_raw(cipher_kind_, e.key.data(),
                                                             e.key.size(), data, length, scratch,
                                                             scratch_cap)) {
                        peer_user_hints[hint_slot] = static_cast<uint32_t>(idx);
                        parsed = *p;
                        matched_key = &e.key;
                        matched_user_hash = e.hash;
                        matched_email_ptr = &e.email;
                        break;
                    }
                }
            }
        } else if (!snap.server_key.empty()) {
            if (auto p = open_classic_udp_packet_raw(cipher_kind_, snap.server_key.data(),
                                                     snap.server_key.size(), data, length, scratch,
                                                     scratch_cap)) {
                parsed = *p;
                matched_key = &snap.server_key;
                matched_user_hash = snap.server_key_hash;
                matched_email_ptr = &kDefaultEmail;
            }
        }
        if (!parsed.has_value() || matched_key == nullptr || matched_email_ptr == nullptr) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(udp_replay_mutex_);
            if (!udp_salt_filter_.check_and_insert(data, cipher_kind_.salt_size, batch_tp)) {
                return;
            }
        }
        parsed->client_session_id = peer_hash;
        parsed->packet_id = 0;
        parsed->timestamp = batch_wall_sec;
    }

    // 2. SIP022 UDP authentication: in AES-128/256-GCM multi-user mode (`serverKey` set
    //    or multiple users registered), EIH authenticated with `iPSK` is mandatory.
    if (!cipher_kind_.is_classic()) {
        const bool require_eih =
            cipher_kind_.supports_eih && (!snap.server_key.empty() || snap.entries.size() != 1);
        if (require_eih) {
            if (!snap.server_key.empty() && !snap.index_by_hash.empty()) {
                struct EihLookupCtx {
                    const AccountSnapshot* snap{nullptr};
                    const AccountSnapshot::Entry* matched{nullptr};
                } lctx{&snap, nullptr};

                auto lookup_fn =
                    +[](void* raw_ctx,
                        const std::array<uint8_t, 16>& h) noexcept -> const std::vector<uint8_t>* {
                    auto* c = static_cast<EihLookupCtx*>(raw_ctx);
                    const size_t* idx = c->snap->index_by_hash.find(h);
                    if (idx == nullptr) return nullptr;
                    c->matched = &c->snap->entries[*idx];
                    return &c->matched->key;
                };

                auto eih_res = open_udp_client_packet_eih_raw(
                    cipher_kind_, snap.server_key.data(), snap.server_key.size(), lookup_fn, &lctx,
                    data, length, scratch, scratch_cap);
                if (eih_res.has_value() && lctx.matched != nullptr) {
                    matched_key = &lctx.matched->key;
                    matched_user_hash = lctx.matched->hash;
                    matched_xchacha = lctx.matched->xchacha;
                    matched_email_ptr = &lctx.matched->email;
                    parsed = eih_res->second;
                }
            }
        } else {
            const size_t n_entries = snap.entries.size();
            if (n_entries > 0) {
                const uint32_t hinted = peer_user_hints[hint_slot];
                if (hinted < n_entries) {
                    const auto& e = snap.entries[hinted];
                    if (auto p = open_udp_client_packet_direct_raw(
                            cipher_kind_, e.key.data(), e.key.size(), e.xchacha.get(), data, length,
                            scratch, scratch_cap)) {
                        parsed = *p;
                        matched_key = &e.key;
                        matched_user_hash = e.hash;
                        matched_xchacha = e.xchacha;
                        matched_email_ptr = &e.email;
                    }
                }
                if (!parsed.has_value()) {
                    for (size_t idx = 0; idx < n_entries; ++idx) {
                        if (idx == hinted) continue;
                        const auto& e = snap.entries[idx];
                        if (auto p = open_udp_client_packet_direct_raw(
                                cipher_kind_, e.key.data(), e.key.size(), e.xchacha.get(), data,
                                length, scratch, scratch_cap)) {
                            peer_user_hints[hint_slot] = static_cast<uint32_t>(idx);
                            parsed = *p;
                            matched_key = &e.key;
                            matched_user_hash = e.hash;
                            matched_xchacha = e.xchacha;
                            matched_email_ptr = &e.email;
                            break;
                        }
                    }
                }
            } else if (!snap.server_key.empty()) {
                if (auto p = open_udp_client_packet_direct_raw(
                        cipher_kind_, snap.server_key.data(), snap.server_key.size(),
                        snap.server_xchacha.get(), data, length, scratch, scratch_cap)) {
                    parsed = *p;
                    matched_key = &snap.server_key;
                    matched_user_hash = snap.server_key_hash;
                    matched_xchacha = snap.server_xchacha;
                    matched_email_ptr = &kDefaultEmail;
                }
            }
        }
    }

    if (!parsed.has_value() || matched_key == nullptr || matched_email_ptr == nullptr ||
        !timestamp_valid(parsed->timestamp, batch_wall_sec)) {
        return;
    }

    // 3. Session lookup + pre-peer-update replay check + 30s session rotation.
    const UdpState::SessionKey skey{matched_user_hash, parsed->client_session_id};
    std::shared_ptr<ClientUdpSession> session;
    std::vector<std::shared_ptr<ClientUdpSession>> evicted_sessions;
    {
        std::lock_guard<std::mutex> lock(state->sessions_mutex);
        if (state->stopping.load(std::memory_order_relaxed)) return;

        state->maybe_rotate_sessions_locked(batch_tp, /*allow_cap_rotate=*/true, evicted_sessions);

        bool rejected = false;
        if (state->mru[0].session && state->mru[0].key == skey) {
            if (!cipher_kind_.is_classic() &&
                !state->mru[0].session->replay.accept(parsed->packet_id)) {
                rejected = true;
            } else {
                session = state->mru[0].session;
            }
        } else if (state->mru[1].session && state->mru[1].key == skey) {
            if (!cipher_kind_.is_classic() &&
                !state->mru[1].session->replay.accept(parsed->packet_id)) {
                rejected = true;
            } else {
                std::swap(state->mru[0], state->mru[1]);
                session = state->mru[0].session;
            }
        } else if (auto* found = state->sessions_curr.find(skey)) {
            if (!cipher_kind_.is_classic() && !(*found)->replay.accept(parsed->packet_id)) {
                rejected = true;
            } else {
                session = *found;
                state->mru[1] = std::move(state->mru[0]);
                state->mru[0] = {skey, session};
            }
        } else if (auto* pfound = state->sessions_prev.find(skey)) {
            if (!cipher_kind_.is_classic() && !(*pfound)->replay.accept(parsed->packet_id)) {
                rejected = true;
            } else {
                session = *pfound;
                state->sessions_curr.insert_or_assign(skey, session);
                state->sessions_prev.erase(skey);
                state->mru[1] = std::move(state->mru[0]);
                state->mru[0] = {skey, session};
            }
        } else {
            ReplayWindow initial_replay;
            if (!cipher_kind_.is_classic()) {
                if (auto* rcurr = state->replay_curr.find(skey)) {
                    if (!rcurr->accept(parsed->packet_id)) {
                        rejected = true;
                    } else {
                        initial_replay = *rcurr;
                        state->replay_curr.erase(skey);
                        state->replay_prev.erase(skey);
                    }
                } else if (auto* rprev = state->replay_prev.find(skey)) {
                    if (!rprev->accept(parsed->packet_id)) {
                        rejected = true;
                    } else {
                        initial_replay = *rprev;
                        state->replay_prev.erase(skey);
                    }
                } else {
                    (void)initial_replay.accept(parsed->packet_id);
                }
            }
            if (!rejected) {
                session = std::make_shared<ClientUdpSession>();
                session->client_session_id = parsed->client_session_id;
                uint64_t sid = 0;
                fast_random_bytes(reinterpret_cast<uint8_t*>(&sid), sizeof(sid));
                session->server_session_id = sid;
                session->user_key = *matched_key;
                session->xchacha = std::move(matched_xchacha);
                session->email = *matched_email_ptr;
                session->replay = initial_replay;
                state->sessions_curr.insert_or_assign(skey, session);
                state->mru[1] = std::move(state->mru[0]);
                state->mru[0] = {skey, session};
            }
        }

        if (!rejected && session) {
            // Update roaming client peer ONLY after AEAD decryption and replay acceptance.
            session->peer->store(from, static_cast<socklen_t>(from_len));
        }
    }
    for (auto& ev : evicted_sessions) {
        if (ev) ev->abort_targets();
    }
    if (!session) return;

    const uint64_t addr_hash =
        ss_detail::UdpTargetWireKey::compute_hash(parsed->socks_addr, parsed->socks_addr_len);

    // Retry once if an adopted native UDP socket was retired asynchronously by the reactor.
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::shared_ptr<Ss2022UdpTargetStream> stream;
        bool created = false;
        {
            std::lock_guard<std::mutex> slock(session->mutex);
            stream =
                session->find_target_locked(parsed->socks_addr, parsed->socks_addr_len, addr_hash);
            if (!stream) {
                if (session->targets.size() >= kMaxUdpTargetsPerSession) return;

                size_t at = 0;
                std::string dst_host;
                uint16_t dst_port = 0;
                if (!decode_socks_address(parsed->socks_addr, parsed->socks_addr_len, at, dst_host,
                                          dst_port) ||
                    dst_port == 0 || dst_host.size() > 255) {
                    return;
                }

                uint8_t reply_addr[MAX_ENCODED_SOCKS_ADDR_LEN];
                const size_t reply_addr_len =
                    encode_socks_address_to(dst_host, dst_port, reply_addr);
                if (reply_addr_len == 0) return;

                ss_detail::UdpTargetWireKey target_key(parsed->socks_addr, parsed->socks_addr_len,
                                                       addr_hash);
                stream = std::make_shared<Ss2022UdpTargetStream>();
                Ss2022UdpTargetStream* raw_stream = stream.get();
                std::weak_ptr<ClientUdpSession> weak_sess = session;
                auto retire_cb = [weak_sess, target_key, raw_stream]() {
                    if (auto s = weak_sess.lock()) {
                        std::lock_guard<std::mutex> cl(s->mutex);
                        s->erase_target_if_same_locked(target_key, raw_stream);
                    }
                };

                stream->configure_native_adoption(this, reactor_, state->udp_fd, cipher_kind_,
                                                  weak_sess, reply_addr, reply_addr_len, retire_cb);

                // Fallback reply callback used only when Outbound routes UDP via a Landing proxy
                // instead of adopting a native UDP socket.
                Method method_copy = cipher_kind_;
                std::vector<uint8_t> reply_addr_vec(reply_addr, reply_addr + reply_addr_len);
                stream->set_reply(
                    [state, weak_sess, method_copy,
                     reply_addr_vec = std::move(reply_addr_vec)](const uint8_t* payload,
                                                                 size_t payload_len) {
                        if (state->stopping.load(std::memory_order_relaxed) || state->udp_fd < 0) {
                            return;
                        }
                        auto sess = weak_sess.lock();
                        if (!sess) return;
                        thread_local AlignedRawBuf reply_slab(65'536);
                        size_t wire_len = 0;
                        if (method_copy.is_classic()) {
                            wire_len = seal_classic_udp_packet_inplace(
                                method_copy, sess->user_key.data(), sess->user_key.size(),
                                reply_addr_vec.data(), reply_addr_vec.size(), payload, payload_len,
                                /*payload_in_place=*/false, reply_slab.data(),
                                reply_slab.capacity());
                        } else {
                            const uint64_t spkt_id = sess->server_packet_id->fetch_add(
                                1, std::memory_order_relaxed);
                            wire_len = seal_udp_server_packet_inplace(
                                method_copy, sess->user_key.data(), sess->user_key.size(),
                                sess->xchacha.get(), sess->server_session_id, spkt_id,
                                now_timestamp(), sess->client_session_id, reply_addr_vec.data(),
                                reply_addr_vec.size(), payload, payload_len,
                                /*payload_in_place=*/false, reply_slab.data(),
                                reply_slab.capacity());
                        }
                        if (wire_len == 0) return;
                        sockaddr_storage peer_copy{};
                        socklen_t peer_len_copy = 0;
                        if (!sess->peer->load(peer_copy, peer_len_copy) || peer_len_copy == 0) {
                            return;
                        }
                        (void)::sendto(state->udp_fd, reply_slab.data(), wire_len, send_flags(),
                                       reinterpret_cast<const sockaddr*>(&peer_copy),
                                       peer_len_copy);
                    });

                // Seed the first datagram before launching the dial worker so UDP sniffing or
                // immediate native socket adoption sees it with zero wait.
                (void)stream->push(parsed->payload, parsed->payload_len, batch_steady_sec);

                Handoff flow{tag_, session->email,
                             Destination{std::move(dst_host), dst_port, Transport::Udp}, stream};
                session->insert_target_locked(target_key, stream);
                auto task = [this, state, session, stream, flow = std::move(flow),
                             target_key]() mutable {
                    if (!state->stopping.load(std::memory_order_acquire)) {
                        outbound_.dispatch_node(std::move(flow), stats_);
                    }
                    // Adopted native UDP targets stay alive on `SsRelayReactor` until idle
                    // expiry or inbound teardown; only non-adopted/failed dials retire here.
                    if (!stream->is_adopted()) {
                        std::lock_guard<std::mutex> cl(session->mutex);
                        session->erase_target_if_same_locked(target_key, stream.get());
                    }
                };
                if (!start_worker(-1, std::move(task))) {
                    session->erase_target_if_same_locked(target_key, raw_stream);
                    stream->abort();
                    return;
                }
                created = true;
            }
        }

        if (created) return;
        if (stream->push(parsed->payload, parsed->payload_len, batch_steady_sec)) return;

        // Target socket was retired concurrently; evict stale entry and dial fresh once.
        stream->abort();
        ss_detail::UdpTargetWireKey stale_key(parsed->socks_addr, parsed->socks_addr_len,
                                              addr_hash);
        std::lock_guard<std::mutex> slock(session->mutex);
        session->erase_target_if_same_locked(stale_key, stream.get());
    }
}

// ------------------------ SS2022 Landing Client Dialer ----------------------

LandFn make_ss2022_landing(Ss2022LandingConfig config) {
    auto parsed_method = parse_method(config.method);
    std::vector<uint8_t> user_key;
    std::vector<std::vector<uint8_t>> identity_keys;
    bool valid_settings = false;
    if (parsed_method.has_value() && !config.address.empty() && config.port != 0) {
        valid_settings =
            parse_password_keys(*parsed_method, config.password, user_key, identity_keys);
    }

    return [cfg = std::move(config), parsed_method, valid_settings,
            ukey = std::move(user_key),
            id_keys = std::move(identity_keys)](
               const Destination& destination) -> std::shared_ptr<InboundStream> {
        if (!valid_settings || !parsed_method.has_value() || destination.host.empty() ||
            destination.port == 0) {
            throw OpenError(OpenError::Kind::Transport);
        }

        const Method& method = *parsed_method;
        auto candidates = resolve_endpoint_ips(cfg.address, cfg.dns);
        if (candidates.empty()) {
            throw OpenError(OpenError::Kind::Transport);
        }

        if (destination.transport == Transport::Tcp) {
            int fd = -1;
            for (const auto& ip : candidates) {
                fd = connect_tcp_timeout(ip, cfg.port, kLandingTimeoutMs);
                if (fd >= 0) break;
            }
            if (fd < 0) {
                throw OpenError(OpenError::Kind::Transport);
            }

            std::vector<uint8_t> request_salt(method.salt_size);
            fast_random_bytes(request_salt.data(), request_salt.size());

            uint8_t up_subkey[32];
            if (!derive_session_subkey(method, ukey.data(), ukey.size(), request_salt.data(),
                                       request_salt.size(), up_subkey)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            if (method.is_classic()) {
                uint8_t addr_buf[MAX_ENCODED_SOCKS_ADDR_LEN];
                size_t addr_len =
                    encode_socks_address_to(destination.host, destination.port, addr_buf);
                if (addr_len == 0 || addr_len > kClassicMaxChunk) {
                    ::close(fd);
                    throw OpenError(OpenError::Kind::Transport);
                }
                std::vector<uint8_t> pending_addr(addr_buf, addr_buf + addr_len);
                struct timeval zero_tv{};
                ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
                return std::make_shared<Ss2022TcpLandingStream>(
                    fd, method, ukey, std::move(request_salt), up_subkey, std::move(pending_addr));
            }

            uint8_t first_chunk[MAX_ENCODED_SOCKS_ADDR_LEN + 2 + 64];
            size_t addr_len =
                encode_socks_address_to(destination.host, destination.port, first_chunk);
            if (addr_len == 0) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            uint8_t rnd = 32;
            fast_random_bytes(&rnd, 1);
            uint16_t pad_len = static_cast<uint16_t>(16 + (rnd % 49));
            first_chunk[addr_len] = static_cast<uint8_t>(pad_len >> 8);
            first_chunk[addr_len + 1] = static_cast<uint8_t>(pad_len & 0xFF);
            std::memset(first_chunk + addr_len + 2, 0, pad_len);
            const size_t first_chunk_len = addr_len + 2 + pad_len;

            uint8_t hdr_plain[11];
            hdr_plain[0] = 0;
            uint64_t stamp = now_timestamp();
            for (int i = 0; i < 8; ++i) {
                hdr_plain[1 + i] = static_cast<uint8_t>(stamp >> (56 - i * 8));
            }
            hdr_plain[9] = static_cast<uint8_t>(first_chunk_len >> 8);
            hdr_plain[10] = static_cast<uint8_t>(first_chunk_len & 0xFF);

            const size_t eih_count = (method.supports_eih ? id_keys.size() : 0);
            std::vector<uint8_t> wire(request_salt.size() + eih_count * 16 +
                                      (sizeof(hdr_plain) + kAeadTagLen) +
                                      (first_chunk_len + kAeadTagLen));
            size_t wpos = 0;
            std::memcpy(wire.data(), request_salt.data(), request_salt.size());
            wpos += request_salt.size();

            for (size_t i = 0; i < eih_count; ++i) {
                const auto& ipsk = id_keys[i];
                const auto& next_psk = (i + 1 < eih_count) ? id_keys[i + 1] : ukey;
                uint8_t id_subkey[32];
                derive_identity_subkey(ipsk.data(), ipsk.size(), request_salt.data(),
                                       request_salt.size(), id_subkey);
                uint8_t hash16[16];
                identity_hash16(next_psk.data(), next_psk.size(), hash16);
                if (!aes_ecb_encrypt_block(id_subkey, method.key_size, hash16,
                                           wire.data() + wpos)) {
                    ::close(fd);
                    throw OpenError(OpenError::Kind::Transport);
                }
                wpos += 16;
            }

            AeadCipher handshake_cipher(method.kind, up_subkey, method.key_size);
            if (!handshake_cipher.seal_to(0, hdr_plain, sizeof(hdr_plain), nullptr, 0,
                                          wire.data() + wpos)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            wpos += sizeof(hdr_plain) + kAeadTagLen;
            if (!handshake_cipher.seal_to(1, first_chunk, first_chunk_len, nullptr, 0,
                                          wire.data() + wpos)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            wpos += first_chunk_len + kAeadTagLen;

            if (!write_all(fd, wire.data(), wpos)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            struct timeval zero_tv{};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));

            return std::make_shared<Ss2022TcpLandingStream>(
                fd, method, ukey, std::move(request_salt), up_subkey);
        }

        // Transport::Udp
        int udp_fd = -1;
        for (const auto& ip : candidates) {
            sockaddr_storage ss{};
            socklen_t ss_len = 0;
            int family = 0;
            if (!parse_ip_sockaddr(ip, cfg.port, ss, ss_len, family)) continue;
            int candidate = ::socket(family, SOCK_DGRAM, 0);
            if (candidate < 0) continue;
            set_socket_nosigpipe(candidate, /*tcp=*/false);
            tune_udp_socket_buffers(candidate);
            if (::connect(candidate, reinterpret_cast<const sockaddr*>(&ss), ss_len) == 0) {
                udp_fd = candidate;
                break;
            }
            ::close(candidate);
        }
        if (udp_fd < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }

        uint64_t client_session_id = 0;
        fast_random_bytes(reinterpret_cast<uint8_t*>(&client_session_id),
                          sizeof(client_session_id));

        return std::make_shared<Ss2022UdpLandingStream>(udp_fd, method, ukey, id_keys,
                                                        client_session_id, destination);
    };
}

}  // namespace kerlico
