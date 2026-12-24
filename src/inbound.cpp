#include "inbound.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

namespace {

constexpr size_t kClassicMaxChunk = 0x3FFF;
constexpr size_t kAeadTagLen = 16;
constexpr size_t kSealedLenSize = 2 + kAeadTagLen;
constexpr size_t kMaxResponseOverhead = 32 + (1 + 8 + 32 + 2 + kAeadTagLen) + kAeadTagLen;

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
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void set_socket_nosigpipe(int fd, bool tcp) {
    if (tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

void set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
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

uint16_t socket_bound_port(int fd) {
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
    // FNV-1a 64-bit hash of peer IP + port for stateless classic SS UDP sessions.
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
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        mix(&s4->sin_addr, sizeof(s4->sin_addr));
        mix(&s4->sin_port, sizeof(s4->sin_port));
    } else if (ss.ss_family == AF_INET6) {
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
        size_t want = std::max<size_t>(sizeof(tmp), min_needed - buf.size());
        size_t chunk = std::min(sizeof(tmp), want);
        ssize_t n = ::recv(fd, tmp, chunk, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        buf.insert(buf.end(), tmp, tmp + n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t length) {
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

uint64_t now_timestamp() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool timestamp_valid(uint64_t stamp, uint64_t now) {
    return now > stamp ? (now - stamp <= TIMESTAMP_MAX_DIFF)
                       : (stamp - now <= TIMESTAMP_MAX_DIFF);
}

// Room for a full frame, including the salt and first response header.
struct WireRxBuffer {
    AlignedRawBuf buf;
    size_t pos{0};
    size_t len{0};

    explicit WireRxBuffer(const Method& method)
        : buf(method.is_classic() ? 32 * 1024 : max_chunk(method) + kMaxResponseOverhead) {}

    const uint8_t* data() const { return buf.data() + pos; }
    size_t avail() const { return len - pos; }

    void seed(const uint8_t* src, size_t n) {
        if (src == nullptr || n == 0) return;
        buf.ensure_capacity(n);
        std::memcpy(buf.data(), src, n);
        pos = 0;
        len = n;
    }

    void consume(size_t n) {
        pos += n;
        if (pos == len) {
            pos = 0;
            len = 0;
        }
    }

    // Append in place unless this frame would straddle the end of the slab.
    void prepare(size_t need) {
        if (need <= buf.capacity() - pos) return;
        len -= pos;
        if (len > 0) std::memmove(buf.data(), buf.data() + pos, len);
        pos = 0;
        buf.ensure_capacity(need, len);
    }

    // Ensures at least `need` unread wire bytes are contiguous at `data()` within
    // `deadline`. On timeout, preserves any already-received bytes untouched and
    // sets `timed_out = true`.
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

    // Ensures at least `need` unread wire bytes are contiguous at `data()`.
    // Sets `clean_eof = true` iff socket hit EOF at an exact frame boundary (`len - pos == 0`).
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
                 uint64_t initial_up_counter = 2)
        : fd_(fd),
          method_(method),
          key_(std::move(key)),
          request_salt_(std::move(request_salt)),
          reply_salt_(std::move(reply_salt)),
          up_counter_(initial_up_counter),
          tx_buf_(max_chunk(method) + kMaxResponseOverhead),
          wire_rx_(method),
          read_buf_(std::move(initial_data)),
          read_len_(read_buf_.size()) {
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
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        if (read_pos_ < read_len_) {
            size_t n = std::min(capacity, read_len_ - read_pos_);
            std::memcpy(buffer, read_buf_.data() + read_pos_, n);
            read_pos_ += n;
            if (read_pos_ == read_len_) {
                read_pos_ = 0;
                read_len_ = 0;
            }
            return n;
        }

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

        // Fast path: decrypt directly into caller's buffer with zero extra memcpy or allocation.
        if (capacity >= chunk_len) {
            if (!up_->open_to(up_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0, buffer)) {
                return 0;
            }
            wire_rx_.consume(sealed_chunk_len);
            up_counter_ += 1;
            return chunk_len;
        }

        if (read_buf_.size() < chunk_len) {
            read_buf_.resize(chunk_len);
        }
        if (!up_->open_to(up_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0,
                          read_buf_.data())) {
            return 0;
        }
        wire_rx_.consume(sealed_chunk_len);
        up_counter_ += 1;

        std::memcpy(buffer, read_buf_.data(), capacity);
        read_pos_ = capacity;
        read_len_ = chunk_len;
        return capacity;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        size_t offset = 0;
        while (offset < length) {
            size_t slice_len = std::min(length - offset, max_chunk(method_));
            if (!write_record(data + offset, slice_len)) return offset;
            last_io_sec_.store(now_steady_sec(), std::memory_order_relaxed);
            offset += slice_len;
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
        if (capacity == 0) return 0;
        if (read_pos_ < read_len_) {
            return static_cast<int64_t>(read(buffer, capacity));
        }

        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        bool clean_eof = false;
        bool timed_out = false;
        if (!wire_rx_.ensure_until(fd_, kSealedLenSize, deadline, clean_eof, timed_out)) {
            return timed_out ? -1 : 0;
        }
        // Peek length without consuming `wire_rx_` or mutating `up_counter_`
        // until the full encrypted chunk has also arrived within `deadline`.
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

        if (capacity >= chunk_len) {
            if (!up_->open_to(up_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0, buffer)) {
                return 0;
            }
            wire_rx_.consume(sealed_chunk_len);
            up_counter_ += 1;
            return static_cast<int64_t>(chunk_len);
        }

        if (read_buf_.size() < chunk_len) {
            read_buf_.resize(chunk_len);
        }
        if (!up_->open_to(up_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0,
                          read_buf_.data())) {
            return 0;
        }
        wire_rx_.consume(sealed_chunk_len);
        up_counter_ += 1;

        std::memcpy(buffer, read_buf_.data(), capacity);
        read_pos_ = capacity;
        read_len_ = chunk_len;
        return static_cast<int64_t>(capacity);
    }

private:
    bool write_record(const uint8_t* data, size_t length) {
        if (!header_sent_) {
            header_sent_ = true;
            if (method_.is_classic()) {
                size_t out_pos = 0;
                std::memcpy(tx_buf_.data(), reply_salt_.data(), reply_salt_.size());
                out_pos += reply_salt_.size();

                const uint8_t len_plain[2] = {static_cast<uint8_t>(length >> 8),
                                              static_cast<uint8_t>(length & 0xFF)};
                if (!down_->seal_to(0, len_plain, 2, nullptr, 0, tx_buf_.data() + out_pos)) {
                    return false;
                }
                out_pos += kSealedLenSize;
                if (!down_->seal_to(1, data, length, nullptr, 0, tx_buf_.data() + out_pos)) {
                    return false;
                }
                out_pos += length + kAeadTagLen;
                down_counter_ = 2;
                return write_all(fd_, tx_buf_.data(), out_pos);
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
            std::memcpy(tx_buf_.data(), reply_salt_.data(), reply_salt_.size());
            out_pos += reply_salt_.size();

            if (!down_->seal_to(0, header_plain, hp_len, nullptr, 0, tx_buf_.data() + out_pos)) {
                return false;
            }
            out_pos += hp_len + kAeadTagLen;

            if (!down_->seal_to(1, data, length, nullptr, 0, tx_buf_.data() + out_pos)) {
                return false;
            }
            out_pos += length + kAeadTagLen;
            down_counter_ = 2;
            return write_all(fd_, tx_buf_.data(), out_pos);
        }

        const uint8_t len_plain[2] = {static_cast<uint8_t>(length >> 8),
                                      static_cast<uint8_t>(length & 0xFF)};
        if (!down_->seal_to(down_counter_, len_plain, 2, nullptr, 0, tx_buf_.data())) {
            return false;
        }
        if (!down_->seal_to(down_counter_ + 1, data, length, nullptr, 0,
                            tx_buf_.data() + kSealedLenSize)) {
            return false;
        }
        down_counter_ += 2;
        return write_all(fd_, tx_buf_.data(), kSealedLenSize + length + kAeadTagLen);
    }

    int fd_;
    Method method_;
    std::vector<uint8_t> key_;
    std::vector<uint8_t> request_salt_, reply_salt_;
    std::optional<AeadCipher> up_, down_;
    uint64_t up_counter_{2};  // 0 = request header, 1 = first chunk already decrypted
    uint64_t down_counter_{0};
    bool header_sent_{false};
    AlignedRawBuf tx_buf_;
    WireRxBuffer wire_rx_;
    std::vector<uint8_t> read_buf_;
    size_t read_pos_{0};
    size_t read_len_{0};
    std::atomic<int64_t> last_io_sec_{now_steady_sec()};
};

// ------------------------ Server UDP Session & Stream -----------------------

class Ss2022UdpTargetStream : public InboundStream {
public:
    Ss2022UdpTargetStream() = default;

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait_for(lock, std::chrono::seconds(60),
                        [&] { return !pending_.empty() || closed_; });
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

    void push(std::vector<uint8_t> payload) {
        if (payload.size() > kMaxUdpQueueBytes) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || pending_.size() >= kMaxUdpQueuePackets ||
                queued_bytes_ + payload.size() > kMaxUdpQueueBytes) {
                return;
            }
            queued_bytes_ += payload.size();
            pending_.push_back(std::move(payload));
        }
        ready_.notify_one();
    }

    void close_input() {
        std::deque<std::vector<uint8_t>> drained;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            drained.swap(pending_);
            queued_bytes_ = 0;
        }
        ready_.notify_all();
    }

    void set_reply(std::function<void(const uint8_t*, size_t)> fn) {
        on_reply_ = std::move(fn);
    }

    void report_connect(bool) override {}

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t queued_bytes_{0};
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

struct ClientUdpSession {
    uint64_t client_session_id{0};
    uint64_t server_session_id{0};
    std::atomic<uint64_t> server_packet_id{0};
    std::vector<uint8_t> user_key;
    std::shared_ptr<const XChaChaCipher> xchacha;
    std::string email;

    std::mutex mutex;
    sockaddr_storage peer{};
    socklen_t peer_len{0};
    ReplayWindow replay;
    std::map<std::string, std::shared_ptr<Ss2022UdpTargetStream>, std::less<>> targets;
};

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
          classic_header_sent_atomic_(pending_classic_addr.empty()),
          pending_classic_addr_(std::move(pending_classic_addr)),
          tx_buf_(32 + kSealedLenSize + max_chunk(method) + kAeadTagLen),
          wire_rx_(method) {
        up_.emplace(method_.kind, up_subkey, method_.key_size);
    }

    ~Ss2022TcpLandingStream() override {
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            closing_ = true;
        }
        tx_init_cv_.notify_all();
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;

        // For Classic SS lazy coalescing: if read() starts before the first write()
        // (e.g. relay spawns both threads simultaneously, or server-first protocols
        // like SSH/SMTP/MySQL), wait up to 50ms for a client write() to coalesce
        // SOCKS5_ADDR || first_payload; if none arrives, flush SOCKS5_ADDR alone so
        // server-first banners never deadlock.
        if (!classic_header_sent_atomic_.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lock(tx_mutex_);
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
        }

        for (;;) {
            if (read_pos_ < read_len_) {
                size_t n = std::min(capacity, read_len_ - read_pos_);
                std::memcpy(buffer, read_buf_.data() + read_pos_, n);
                read_pos_ += n;
                if (read_pos_ == read_len_) {
                    read_pos_ = 0;
                    read_len_ = 0;
                }
                return n;
            }

            if (!response_header_read_) {
                bool clean_eof = false;
                if (!wire_rx_.ensure(fd_, method_.salt_size, clean_eof)) {
                    if (clean_eof) return 0;
                    throw OpenError(OpenError::Kind::Transport);
                }

                // Reject reflected request salt (sing-shadowsocks 854fa8ee):
                // prevents a MITM from echoing our own encrypted request bytes
                // back as a valid server stream.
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

                if (hdr_plain[0] != 1) {  // StreamType::Server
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

                if (capacity >= first_len) {
                    if (!down_->open_to(1, wire_rx_.data(), sealed_first_len, nullptr, 0, buffer)) {
                        throw OpenError(OpenError::Kind::Transport);
                    }
                    wire_rx_.consume(sealed_first_len);
                    return first_len;
                }

                if (read_buf_.size() < first_len) {
                    read_buf_.resize(first_len);
                }
                if (!down_->open_to(1, wire_rx_.data(), sealed_first_len, nullptr, 0,
                                    read_buf_.data())) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                wire_rx_.consume(sealed_first_len);
                std::memcpy(buffer, read_buf_.data(), capacity);
                read_pos_ = capacity;
                read_len_ = first_len;
                return capacity;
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

            // Fast path: decrypt directly into caller's buffer with zero extra memcpy or alloc.
            if (capacity >= chunk_len) {
                if (!down_->open_to(down_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0,
                                    buffer)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                wire_rx_.consume(sealed_chunk_len);
                down_counter_ += 1;
                return chunk_len;
            }

            if (read_buf_.size() < chunk_len) {
                read_buf_.resize(chunk_len);
            }
            if (!down_->open_to(down_counter_, wire_rx_.data(), sealed_chunk_len, nullptr, 0,
                                read_buf_.data())) {
                throw OpenError(OpenError::Kind::Transport);
            }
            wire_rx_.consume(sealed_chunk_len);
            down_counter_ += 1;

            std::memcpy(buffer, read_buf_.data(), capacity);
            read_pos_ = capacity;
            read_len_ = chunk_len;
            return capacity;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        std::unique_lock<std::mutex> lock(tx_mutex_);
        size_t offset = 0;
        if (!classic_header_sent_) {
            if (!flush_classic_header_locked(data, length, offset)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            tx_init_cv_.notify_all();
        }
        while (offset < length) {
            size_t slice_len = std::min(length - offset, max_chunk(method_));
            const uint8_t len_plain[2] = {static_cast<uint8_t>(slice_len >> 8),
                                          static_cast<uint8_t>(slice_len & 0xFF)};
            if (!up_->seal_to(up_counter_, len_plain, 2, nullptr, 0, tx_buf_.data()) ||
                !up_->seal_to(up_counter_ + 1, data + offset, slice_len, nullptr, 0,
                              tx_buf_.data() + kSealedLenSize)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            up_counter_ += 2;

            if (!write_all(fd_, tx_buf_.data(), kSealedLenSize + slice_len + kAeadTagLen)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            offset += slice_len;
        }
        return length;
    }

    void close_write() override {
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            if (!classic_header_sent_) {
                size_t unused = 0;
                (void)flush_classic_header_locked(nullptr, 0, unused);
            }
        }
        tx_init_cv_.notify_all();
        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
    }

    void abort() override {
        {
            std::lock_guard<std::mutex> lock(tx_mutex_);
            closing_ = true;
        }
        tx_init_cv_.notify_all();
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }

private:
    bool flush_classic_header_locked(const uint8_t* payload, size_t payload_len,
                                     size_t& payload_consumed) {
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

        if (take == 0) {
            if (!up_->seal_to(1, pending_classic_addr_.data(), addr_len, nullptr, 0,
                              tx_buf_.data() + wpos)) {
                return false;
            }
        } else {
            std::vector<uint8_t> chunk0_plain(chunk0_len);
            std::memcpy(chunk0_plain.data(), pending_classic_addr_.data(), addr_len);
            std::memcpy(chunk0_plain.data() + addr_len, payload, take);
            if (!up_->seal_to(1, chunk0_plain.data(), chunk0_len, nullptr, 0,
                              tx_buf_.data() + wpos)) {
                return false;
            }
        }
        wpos += chunk0_len + kAeadTagLen;
        up_counter_ = 2;
        classic_header_sent_ = true;
        classic_header_sent_atomic_.store(true, std::memory_order_release);
        pending_classic_addr_.clear();
        payload_consumed = take;
        return write_all(fd_, tx_buf_.data(), wpos);
    }

    int fd_;
    Method method_;
    std::vector<uint8_t> user_key_;
    std::vector<uint8_t> request_salt_;
    std::mutex tx_mutex_;
    std::condition_variable tx_init_cv_;
    std::optional<AeadCipher> up_;
    std::optional<AeadCipher> down_;
    uint64_t up_counter_{2};
    uint64_t down_counter_{0};
    bool classic_header_sent_{true};
    std::atomic<bool> classic_header_sent_atomic_{true};
    bool closing_{false};
    std::vector<uint8_t> pending_classic_addr_;
    bool response_header_read_{false};
    AlignedRawBuf tx_buf_;
    WireRxBuffer wire_rx_;
    std::vector<uint8_t> read_buf_;
    size_t read_pos_{0};
    size_t read_len_{0};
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
          last_activity_sec_(now_steady_sec()) {
        if (method_.kind == CipherKind::ChaCha20Poly1305 && user_key_.size() == 32) {
            xchacha_.emplace(user_key_.data(), user_key_.size());
        }
        tx_wire_.reserve(2048);
        rx_scratch_.reserve(2048);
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
        uint8_t raw[65'535];
        const XChaChaCipher* xc = xchacha_.has_value() ? &(*xchacha_) : nullptr;
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) return 0;
            if (now_steady_sec() - last_activity_sec_.load(std::memory_order_relaxed) >=
                kUdpIdleTimeoutSec) {
                return 0;  // 300s idle UDP timeout
            }

            pollfd pfd{udp_fd_, POLLIN, 0};
            int pr = ::poll(&pfd, 1, kUdpPollSliceMs);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return 0;
            }
            if (pr == 0) continue;
            if ((pfd.revents & POLLNVAL) != 0) return 0;

            ssize_t n = ::recv(udp_fd_, raw, sizeof(raw), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            if (n == 0) return 0;

            if (method_.is_classic()) {
                auto parsed = open_classic_udp_packet_view(
                    method_, user_key_, raw, static_cast<size_t>(n), rx_scratch_);
                if (!parsed.has_value()) continue;
                std::vector<uint8_t> salt_vec(raw, raw + method_.salt_size);
                if (!classic_salt_replay_.check_and_insert(salt_vec)) continue;
                last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
                size_t copy_len = std::min(capacity, parsed->payload_len);
                if (copy_len > 0) {
                    std::memcpy(buffer, parsed->payload, copy_len);
                }
                return copy_len;
            }

            auto parsed = open_udp_server_packet_view(
                method_, user_key_, xc, raw, static_cast<size_t>(n), rx_scratch_);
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
    std::vector<uint8_t> rx_scratch_;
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
    std::map<std::array<uint8_t, 16>, size_t> index_by_hash;
};

struct Ss2022Inbound::UdpState {
    struct SessionKey {
        std::array<uint8_t, 16> user_hash{};
        uint64_t client_session_id{0};

        bool operator<(const SessionKey& o) const noexcept {
            if (client_session_id != o.client_session_id) {
                return client_session_id < o.client_session_id;
            }
            return user_hash < o.user_hash;
        }
    };

    int udp_fd{-1};
    std::atomic<bool> stopping{false};
    std::mutex sessions_mutex;
    std::map<SessionKey, std::shared_ptr<ClientUdpSession>> sessions_curr;
    std::map<SessionKey, std::shared_ptr<ClientUdpSession>> sessions_prev;
    std::chrono::steady_clock::time_point last_rotate{std::chrono::steady_clock::now()};
};

Ss2022Inbound::Ss2022Inbound(std::string tag, Outbound& outbound, Stats& stats,
                             std::string method)
    : tag_(std::move(tag)),
      outbound_(outbound),
      stats_(stats),
      method_(std::move(method)),
      account_snapshot_(std::make_shared<AccountSnapshot>()) {
    if (auto parsed = parse_method(method_)) cipher_kind_ = *parsed;
}

Ss2022Inbound::~Ss2022Inbound() {
    stopping_.store(true);
    // Closing the sole writer wakes both pollers even on systems where
    // shutdown on a listener or unconnected UDP socket returns ENOTCONN.
    if (stop_pipe_[1] >= 0) ::close(stop_pipe_[1]);
    const int listener = listen_fd_.load();
    if (listener >= 0) ::shutdown(listener, SHUT_RDWR);
    if (udp_state_) {
        udp_state_->stopping.store(true);
        if (udp_state_->udp_fd >= 0) ::shutdown(udp_state_->udp_fd, SHUT_RDWR);
    }
    // Keep descriptors reserved until their last possible users have exited.
    if (accept_thread_.joinable()) accept_thread_.join();
    if (listener >= 0) ::close(listener);
    if (udp_thread_.joinable()) udp_thread_.join();
    if (stop_pipe_[0] >= 0) ::close(stop_pipe_[0]);
    if (udp_state_) {
        std::lock_guard<std::mutex> lock(udp_state_->sessions_mutex);
        auto close_map = [](auto& smap) {
            for (auto& [skey, sess] : smap) {
                (void)skey;
                if (!sess) continue;
                std::lock_guard<std::mutex> slock(sess->mutex);
                for (auto& [tkey, stream] : sess->targets) {
                    (void)tkey;
                    if (stream) stream->close_input();
                }
                sess->targets.clear();
            }
            smap.clear();
        };
        close_map(udp_state_->sessions_curr);
        close_map(udp_state_->sessions_prev);
    }

    std::unique_lock<std::mutex> lock(conn_mutex_);
    for (int fd : active_fds_) {
        ::shutdown(fd, SHUT_RDWR);
    }
    conn_cv_.wait(lock, [this] { return active_workers_ == 0; });
    if (udp_state_ && udp_state_->udp_fd >= 0) ::close(udp_state_->udp_fd);
}

void Ss2022Inbound::untrack_fd(int fd) {
    std::lock_guard<std::mutex> lock(conn_mutex_);
    active_fds_.erase(fd);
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
        snap->index_by_hash[entry.hash] = idx;
        snap->entries.push_back(std::move(entry));
    }
    account_snapshot_ = std::move(snap);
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

    if (stop_pipe_[0] < 0 && ::pipe(stop_pipe_) != 0) return false;
    if (transport == Transport::Tcp) {
        if (listen_fd_ >= 0) return false;
        int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) return false;
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (family == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
                ::close(fd);
                return false;
            }
        }
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
            ::listen(fd, 64) < 0) {
            ::close(fd);
            return false;
        }
        int flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            ::close(fd);
            return false;
        }
        listen_fd_ = fd;
        accept_thread_ = std::thread([this]() { serve(); });
        return true;
    }

    // Transport::Udp
    if (udp_state_ && udp_state_->udp_fd >= 0) return false;
    int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    set_socket_nosigpipe(fd, /*tcp=*/false);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
            ::close(fd);
            return false;
        }
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0) {
        ::close(fd);
        return false;
    }
    udp_state_ = std::make_shared<UdpState>();
    udp_state_->udp_fd = fd;
    udp_thread_ = std::thread([this]() { serve_udp(); });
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
    // Reject duplicate keys/hashes belonging to a different user instead of
    // silently overwriting the existing user's identity and corrupting stats.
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

void Ss2022Inbound::serve() {
    const int listener = listen_fd_.load();
    pollfd fds[] = {{listener, POLLIN, 0}, {stop_pipe_[0], POLLIN, 0}};
    while (!stopping_.load()) {
        if (::poll(fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[1].revents || stopping_.load()) break;
        int fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0) continue;
        // BSD sockets inherit O_NONBLOCK from the listener.
        int flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || ((flags & O_NONBLOCK) && ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0)) {
            ::close(fd);
            continue;
        }
        set_socket_nosigpipe(fd, /*tcp=*/true);
        {
            std::lock_guard<std::mutex> lock(conn_mutex_);
            if (stopping_.load()) {
                ::close(fd);
                break;
            }
            active_fds_.insert(fd);
            ++active_workers_;
        }
        spawn_detached_worker([this, fd]() {
            handle_connection(fd);
            // handle_connection untracks before close. A new connection may
            // already own the same fd number by the time it returns.
            std::lock_guard<std::mutex> lock(conn_mutex_);
            --active_workers_;
            conn_cv_.notify_all();
        });
    }
}

void Ss2022Inbound::handle_connection(int fd) {
    // Uniform RST close on all handshake/auth failures (SIP022 §3.1.3): prevents
    // FIN-vs-RST unread-bytes oracle from leaking salt/EIH/header boundaries.
    auto abort_untracked = [this, fd]() {
        struct linger lg{};
        lg.l_onoff = 1;
        lg.l_linger = 0;
        ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        untrack_fd(fd);
        ::close(fd);
    };

    // Enforce both socket-level and total wall-clock 15s handshake deadline.
    set_socket_timeouts(fd, kHandshakeTimeoutMs);
    const auto hs_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeTimeoutMs);

    const size_t salt_size = cipher_kind_.salt_size;

    if (cipher_kind_.is_classic()) {
        const int classic_timeout_ms = classic_drain_timeout_ms_.load(std::memory_order_acquire);
        set_socket_timeouts(fd, classic_timeout_ms);
        const auto classic_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(classic_timeout_ms);

        // Classic Shadowsocks AEAD anti-probing defense (shadowsocks-rust#292, IMC '20):
        // Never emit an immediate SO_LINGER(0) RST on auth/replay/header failure, which
        // would leak the exact 34B/50B length-chunk verification boundary. Instead,
        // silently drain incoming bytes until peer EOF or deadline, then close cleanly.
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

        // Classic Shadowsocks AEAD (SIP004) TCP handshake:
        //   [salt (salt_size)] [AEAD(0, BE16(len))] [AEAD(1, SOCKS5_ADDR || initial_data)] ...
        std::vector<uint8_t> init_buf;
        init_buf.reserve(2048);
        if (!read_into_until(fd, init_buf, salt_size + kSealedLenSize, classic_deadline)) {
            drain_and_close();
            return;
        }

        std::vector<uint8_t> salt(init_buf.begin(),
                                  init_buf.begin() + static_cast<std::ptrdiff_t>(salt_size));

        std::shared_ptr<const AccountSnapshot> snap;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            snap = account_snapshot_;
        }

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

        // Post-AEAD long-retention Ping-Pong Bloom filter (never pollute filter
        // before both counter 0 & 1 verify; isolated from UDP traffic).
        {
            std::lock_guard<std::mutex> lock(tcp_replay_mutex_);
            if (!classic_tcp_salt_filter_.check_and_insert(salt)) {
                drain_and_close();
                return;
            }
        }

        // Decode target SOCKS5 address; handle rare clients that fragment the address across chunks.
        std::string dst_host;
        uint16_t dst_port = 0;
        size_t addr_consumed = 0;
        for (;;) {
            size_t at = 0;
            if (decode_socks_address(plain_buf.data(), plain_buf.size(), at, dst_host, dst_port)) {
                addr_consumed = at;
                break;
            }
            // Reject obviously malformed address types cleanly via silent drain.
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
            if (::getentropy(reply_salt.data(), reply_salt.size()) != 0) {
                drain_and_close();
                return;
            }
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
                                                     leftover_len, up_counter);
        Handoff flow{tag_, std::move(matched_email),
                     Destination{dst_host, dst_port, Transport::Tcp}, stream};
        outbound_.dispatch_node(std::move(flow), stats_);
        untrack_fd(fd);
        return;
    }

    constexpr size_t kHeaderPlainLen = 1 + 8 + 2;
    constexpr size_t kSealedHeaderLen = kHeaderPlainLen + kAeadTagLen;  // 27 bytes

    // Read initial bytes into a unified buffer (up to 2048B in a single recv)
    // rather than sequential fixed-length reads that leak wire boundaries.
    std::vector<uint8_t> init_buf;
    init_buf.reserve(2048);
    if (!read_into_until(fd, init_buf, salt_size + kSealedHeaderLen, hs_deadline)) {
        abort_untracked();
        return;
    }

    std::vector<uint8_t> salt(init_buf.begin(),
                              init_buf.begin() + static_cast<std::ptrdiff_t>(salt_size));

    std::shared_ptr<const AccountSnapshot> snap;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        snap = account_snapshot_;
    }

    uint8_t plain[kHeaderPlainLen];
    const std::vector<uint8_t>* matched_key = nullptr;
    std::string matched_email;
    size_t header_end = salt_size + kSealedHeaderLen;

    auto try_eih = [&]() -> bool {
        if (!cipher_kind_.supports_eih || snap->server_key.empty() ||
            init_buf.size() < salt_size + 16 + kSealedHeaderLen) {
            return false;
        }
        uint8_t id_subkey[32];
        derive_identity_subkey(snap->server_key.data(), snap->server_key.size(), salt.data(),
                               salt.size(), id_subkey);
        std::array<uint8_t, 16> user_hash{};
        if (!aes_ecb_decrypt_block(id_subkey, cipher_kind_.key_size, init_buf.data() + salt_size,
                                   user_hash.data())) {
            return false;
        }
        auto it = snap->index_by_hash.find(user_hash);
        if (it == snap->index_by_hash.end()) return false;
        const auto& entry = snap->entries[it->second];
        uint8_t subkey[32];
        derive_subkey(entry.key.data(), entry.key.size(), salt.data(), salt.size(), subkey);
        AeadCipher attempt(cipher_kind_.kind, subkey, entry.key.size());
        if (attempt.open_to(0, init_buf.data() + salt_size + 16, kSealedHeaderLen, nullptr, 0,
                            plain)) {
            matched_key = &entry.key;
            matched_email = entry.email;
            header_end = salt_size + 16 + kSealedHeaderLen;
            return true;
        }
        return false;
    };

    // 1. Check O(1) EIH lookup FIRST when EIH keys are configured and bytes are ready.
    bool tried_eih = false;
    if (cipher_kind_.supports_eih && !snap->server_key.empty() && !snap->index_by_hash.empty() &&
        init_buf.size() >= salt_size + 16 + kSealedHeaderLen) {
        tried_eih = true;
        (void)try_eih();
    }

    // 2. Standard SIP022 single-user / non-EIH handshake attempt.
    if (matched_key == nullptr) {
        uint8_t subkey[32];
        const uint8_t* sealed_hdr = init_buf.data() + salt_size;
        for (const auto& entry : snap->entries) {
            derive_subkey(entry.key.data(), entry.key.size(), salt.data(), salt.size(), subkey);
            AeadCipher attempt(cipher_kind_.kind, subkey, entry.key.size());
            if (attempt.open_to(0, sealed_hdr, kSealedHeaderLen, nullptr, 0, plain)) {
                matched_key = &entry.key;
                matched_email = entry.email;
                header_end = salt_size + kSealedHeaderLen;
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
                header_end = salt_size + kSealedHeaderLen;
            }
        }
    }

    // 3. Fragmented EIH fallback if segment 1 arrived with < salt + 16 + 27 bytes.
    if (matched_key == nullptr && !tried_eih && cipher_kind_.supports_eih &&
        !snap->server_key.empty()) {
        if (!read_into_until(fd, init_buf, salt_size + 16 + kSealedHeaderLen, hs_deadline)) {
            abort_untracked();
            return;
        }
        (void)try_eih();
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

    // Salt replay filter (2-generation sliding window, checked after auth + timestamp).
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
        if (::getentropy(reply_salt.data(), reply_salt.size()) != 0) {
            abort_untracked();
            return;
        }
        if (reply_salt != salt) break;
    }
    if (reply_salt == salt) {
        abort_untracked();
        return;
    }

    // Authenticated: switch from 15s handshake timeout to 300s bidirectional steady-state idle timeout.
    set_tcp_socket_timeouts(fd, kSteadyRecvSliceMs, kSteadyIdleTimeoutMs);

    const uint8_t* leftover_ptr =
        (init_buf.size() > first_chunk_end) ? (init_buf.data() + first_chunk_end) : nullptr;
    const size_t leftover_len =
        (init_buf.size() > first_chunk_end) ? (init_buf.size() - first_chunk_end) : 0;

    // `Ss2022Stream` now owns `fd` and closes it on destruction.
    auto stream = std::make_shared<Ss2022Stream>(fd, cipher_kind_, *matched_key, std::move(salt),
                                                 std::move(reply_salt),
                                                 std::move(request->initial_data), leftover_ptr,
                                                 leftover_len);

    Handoff flow{tag_, std::move(matched_email),
                 Destination{request->host, request->port, Transport::Tcp}, stream};
    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_, std::nullopt);
    untrack_fd(fd);
}

void Ss2022Inbound::serve_udp() {
    auto state = udp_state_;
    if (!state) return;
    uint8_t buffer[65'535];
    std::vector<uint8_t> scratch;
    scratch.reserve(4096);
    int64_t last_idle_sweep_sec = now_steady_sec();
    while (!stopping_.load() && !state->stopping.load()) {
        int ufd = state->udp_fd;
        if (ufd < 0) break;
        pollfd fds[] = {{ufd, POLLIN, 0}, {stop_pipe_[0], POLLIN, 0}};
        int pr = ::poll(fds, 2, 200);
        if (pr > 0 && (fds[1].revents || stopping_.load())) break;
        if (pr < 0) {
            if (errno == EINTR) continue;
            if (stopping_.load() || state->stopping.load()) break;
            continue;
        }
        if (pr == 0) {
            const int64_t now_sec = now_steady_sec();
            if (now_sec - last_idle_sweep_sec >= 15) {
                last_idle_sweep_sec = now_sec;
                const auto now_tp = std::chrono::steady_clock::now();
                {
                    std::lock_guard<std::mutex> lock(state->sessions_mutex);
                    if (now_tp >= state->last_rotate &&
                        (now_tp - state->last_rotate) >= std::chrono::seconds(120)) {
                        state->sessions_curr.clear();
                        state->sessions_prev.clear();
                        state->last_rotate = now_tp;
                    } else if (now_tp >= state->last_rotate &&
                               (now_tp - state->last_rotate) >= std::chrono::seconds(60)) {
                        state->sessions_prev = std::move(state->sessions_curr);
                        state->sessions_curr.clear();
                        state->last_rotate = now_tp;
                    }
                }
                if (cipher_kind_.is_classic()) {
                    std::lock_guard<std::mutex> rlock(udp_replay_mutex_);
                    udp_salt_filter_.prune_idle(now_tp);
                }
            }
            continue;
        }

        sockaddr_storage from{};
        socklen_t from_len = sizeof(from);
        ssize_t n = ::recvfrom(ufd, buffer, sizeof(buffer), MSG_DONTWAIT,
                               reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n <= 0) {
            if (stopping_.load() || state->stopping.load()) break;
            continue;
        }
        handle_udp_packet(buffer, static_cast<size_t>(n), from, static_cast<uint32_t>(from_len),
                          scratch);
    }
}

void Ss2022Inbound::handle_udp_packet(const uint8_t* data, size_t length,
                                      const sockaddr_storage& from, uint32_t from_len,
                                      std::vector<uint8_t>& scratch) {
    auto state = udp_state_;
    if (!state || state->stopping.load()) return;

    std::shared_ptr<const AccountSnapshot> snap;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        snap = account_snapshot_;
    }

    std::optional<UdpClientPacket> parsed;
    const std::vector<uint8_t>* matched_key = nullptr;
    std::array<uint8_t, 16> matched_user_hash{};
    std::shared_ptr<const XChaChaCipher> matched_xchacha;
    const std::string* matched_email_ptr = nullptr;
    static const std::string kDefaultEmail = "ss2022";

    // 1. Classic Shadowsocks AEAD UDP (stateless per-packet random salt + AEAD nonce 0).
    if (cipher_kind_.is_classic()) {
        std::optional<ClassicUdpPacketView> classic_pkt;
        for (const auto& entry : snap->entries) {
            if (auto p = open_classic_udp_packet_view(cipher_kind_, entry.key, data, length,
                                                      scratch)) {
                classic_pkt = std::move(p);
                matched_key = &entry.key;
                matched_user_hash = entry.hash;
                matched_email_ptr = &entry.email;
                break;
            }
        }
        if (!classic_pkt.has_value() && snap->entries.empty() && !snap->server_key.empty()) {
            if (auto p = open_classic_udp_packet_view(cipher_kind_, snap->server_key, data, length,
                                                      scratch)) {
                classic_pkt = std::move(p);
                matched_key = &snap->server_key;
                matched_user_hash = snap->server_key_hash;
                matched_email_ptr = &kDefaultEmail;
            }
        }
        if (!classic_pkt.has_value() || matched_key == nullptr || matched_email_ptr == nullptr ||
            classic_pkt->host.size() > 255) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(udp_replay_mutex_);
            if (!udp_salt_filter_.check_and_insert(data, cipher_kind_.salt_size)) return;
        }
        UdpClientPacket pkt;
        pkt.client_session_id = hash_sockaddr(from);
        pkt.packet_id = 0;
        pkt.timestamp = now_timestamp();
        pkt.host = std::move(classic_pkt->host);
        pkt.port = classic_pkt->port;
        pkt.payload.assign(classic_pkt->payload, classic_pkt->payload + classic_pkt->payload_len);
        parsed = std::move(pkt);
    }

    // 1b. O(1) EIH lookup first when multi-user EIH is configured (SIP022).
    if (!parsed.has_value() && cipher_kind_.supports_eih && !snap->server_key.empty() &&
        !snap->index_by_hash.empty()) {
        const AccountSnapshot::Entry* eih_entry = nullptr;
        auto eih_res = open_udp_client_packet_eih_fast(
            cipher_kind_, snap->server_key,
            [&](const std::array<uint8_t, 16>& h) -> const std::vector<uint8_t>* {
                auto it = snap->index_by_hash.find(h);
                if (it == snap->index_by_hash.end()) return nullptr;
                eih_entry = &snap->entries[it->second];
                return &eih_entry->key;
            },
            data, length, scratch);
        if (eih_res.has_value() && eih_entry != nullptr) {
            matched_key = &eih_entry->key;
            matched_user_hash = eih_entry->hash;
            matched_xchacha = eih_entry->xchacha;
            matched_email_ptr = &eih_entry->email;
            parsed = std::move(eih_res->second);
        }
    }

    // 2. Direct single-user key lookup fallback (SIP022).
    if (!parsed.has_value() && !cipher_kind_.is_classic()) {
        for (const auto& entry : snap->entries) {
            if (auto p = open_udp_client_packet_direct_fast(
                    cipher_kind_, entry.key, entry.xchacha.get(), data, length, scratch)) {
                parsed = std::move(p);
                matched_key = &entry.key;
                matched_user_hash = entry.hash;
                matched_xchacha = entry.xchacha;
                matched_email_ptr = &entry.email;
                break;
            }
        }
    }
    if (!parsed.has_value() && !cipher_kind_.is_classic() && snap->entries.empty() &&
        !snap->server_key.empty()) {
        if (auto p = open_udp_client_packet_direct_fast(cipher_kind_, snap->server_key,
                                                        snap->server_xchacha.get(), data, length,
                                                        scratch)) {
            parsed = std::move(p);
            matched_key = &snap->server_key;
            matched_user_hash = snap->server_key_hash;
            matched_xchacha = snap->server_xchacha;
            matched_email_ptr = &kDefaultEmail;
        }
    }

    if (!parsed.has_value() || matched_key == nullptr || matched_email_ptr == nullptr ||
        parsed->host.size() > 255 || !timestamp_valid(parsed->timestamp, now_timestamp())) {
        return;
    }

    // Scope UDP sessions by (user_hash, client_session_id) with 2-generation
    // sliding time-window so users cannot collide or mass-wipe replay state.
    const UdpState::SessionKey skey{matched_user_hash, parsed->client_session_id};
    std::shared_ptr<ClientUdpSession> session;
    {
        std::lock_guard<std::mutex> lock(state->sessions_mutex);
        if (state->stopping.load()) return;

        auto now = std::chrono::steady_clock::now();
        if (now >= state->last_rotate &&
            (now - state->last_rotate) >= std::chrono::seconds(120)) {
            state->sessions_curr.clear();
            state->sessions_prev.clear();
            state->last_rotate = now;
        } else if ((now >= state->last_rotate &&
                    (now - state->last_rotate) >= std::chrono::seconds(60)) ||
                   state->sessions_curr.size() >= kMaxUdpSessionsPerGen) {
            state->sessions_prev = std::move(state->sessions_curr);
            state->sessions_curr.clear();
            state->last_rotate = now;
        }

        auto it = state->sessions_curr.find(skey);
        if (it != state->sessions_curr.end()) {
            session = it->second;
        } else if (auto pit = state->sessions_prev.find(skey);
                   pit != state->sessions_prev.end()) {
            // Promote active session from previous generation into current.
            session = pit->second;
            state->sessions_curr.emplace(skey, session);
            state->sessions_prev.erase(pit);
        } else {
            session = std::make_shared<ClientUdpSession>();
            session->client_session_id = parsed->client_session_id;
            uint64_t sid = 0;
            ::getentropy(&sid, sizeof(sid));
            session->server_session_id = sid;
            session->user_key = *matched_key;
            session->xchacha = std::move(matched_xchacha);
            session->email = *matched_email_ptr;
            state->sessions_curr.emplace(skey, session);
        }
    }

    char target_key_buf[272];
    std::memcpy(target_key_buf, parsed->host.data(), parsed->host.size());
    int suffix_len = std::snprintf(target_key_buf + parsed->host.size(),
                                   sizeof(target_key_buf) - parsed->host.size(), "|%u",
                                   static_cast<unsigned>(parsed->port));
    if (suffix_len <= 0) return;
    std::string_view target_key_sv(target_key_buf,
                                   parsed->host.size() + static_cast<size_t>(suffix_len));

    std::shared_ptr<Ss2022UdpTargetStream> stream;
    {
        std::lock_guard<std::mutex> slock(session->mutex);
        if (!cipher_kind_.is_classic() && !session->replay.accept(parsed->packet_id)) return;
        session->peer = from;
        session->peer_len = static_cast<socklen_t>(from_len);

        auto tit = session->targets.find(target_key_sv);
        if (tit == session->targets.end()) {
            if (session->targets.size() >= kMaxUdpTargetsPerSession) return;
            std::string target_key(target_key_sv);
            stream = std::make_shared<Ss2022UdpTargetStream>();
            Method method_copy = cipher_kind_;
            std::string reply_host = parsed->host;
            uint16_t reply_port = parsed->port;
            stream->set_reply([state, session, method_copy, reply_host, reply_port](
                                  const uint8_t* payload, size_t payload_len) {
                if (state->stopping.load() || state->udp_fd < 0) return;
                thread_local std::vector<uint8_t> reply_wire;
                if (reply_wire.capacity() > 65'536) {
                    std::vector<uint8_t>().swap(reply_wire);
                }
                if (method_copy.is_classic()) {
                    if (!seal_classic_udp_packet(method_copy, session->user_key, reply_host,
                                                 reply_port, payload, payload_len, reply_wire)) {
                        return;
                    }
                } else {
                    uint64_t spkt_id =
                        session->server_packet_id.fetch_add(1, std::memory_order_relaxed);
                    if (!seal_udp_server_packet_fast(method_copy, session->user_key,
                                                     session->xchacha.get(),
                                                     session->server_session_id, spkt_id,
                                                     now_timestamp(), session->client_session_id,
                                                     reply_host, reply_port, payload, payload_len,
                                                     reply_wire)) {
                        return;
                    }
                }
                sockaddr_storage peer_copy{};
                socklen_t peer_len_copy = 0;
                {
                    std::lock_guard<std::mutex> plock(session->mutex);
                    peer_copy = session->peer;
                    peer_len_copy = session->peer_len;
                }
                if (peer_len_copy == 0) return;
                ::sendto(state->udp_fd, reply_wire.data(), reply_wire.size(), send_flags(),
                         reinterpret_cast<const sockaddr*>(&peer_copy), peer_len_copy);
            });
            session->targets.emplace(target_key, stream);

            {
                std::lock_guard<std::mutex> wlock(conn_mutex_);
                if (stopping_.load() || state->stopping.load()) return;
                ++active_workers_;
            }
            Handoff flow{tag_, session->email,
                         Destination{parsed->host, parsed->port, Transport::Udp}, stream};
            spawn_detached_worker([this, state, session, flow = std::move(flow),
                                   target_key = std::move(target_key)]() mutable {
                if (!state->stopping.load()) {
                    std::vector<Rule> no_rules;
                    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default,
                                       stats_, std::nullopt);
                }
                {
                    std::lock_guard<std::mutex> cl(session->mutex);
                    auto erase_it = session->targets.find(target_key);
                    if (erase_it != session->targets.end()) session->targets.erase(erase_it);
                }
                std::lock_guard<std::mutex> wlock(conn_mutex_);
                --active_workers_;
                conn_cv_.notify_all();
            });
        } else {
            stream = tit->second;
        }
    }

    stream->push(std::move(parsed->payload));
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
            if (::getentropy(request_salt.data(), request_salt.size()) != 0) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }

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
                // Defer sending `[request_salt][AEAD(0, len)][AEAD(1, SOCKS5_ADDR || payload)]`
                // until the first write() so address + first application payload coalesce
                // into a single wire packet (eliminating isolated small first-packet DPI
                // fingerprints), with automatic 50ms fallback flush for server-first protocols.
                std::vector<uint8_t> pending_addr(addr_buf, addr_buf + addr_len);
                struct timeval zero_tv{};
                ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
                return std::make_shared<Ss2022TcpLandingStream>(
                    fd, method, ukey, std::move(request_salt), up_subkey, std::move(pending_addr));
            }

            // Build first payload chunk: [SOCKS_ADDR | padding_len(2 BE, 16..64) | padding].
            // Non-zero padding when initial payload is empty is required by the official
            // SIP022 specification (`ProxyServerStream::handshake` in shadowsocks-rust).
            uint8_t first_chunk[MAX_ENCODED_SOCKS_ADDR_LEN + 2 + 64];
            size_t addr_len =
                encode_socks_address_to(destination.host, destination.port, first_chunk);
            if (addr_len == 0) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            uint8_t rnd = 32;
            if (::getentropy(&rnd, 1) != 0) rnd = 32;
            uint16_t pad_len = static_cast<uint16_t>(16 + (rnd % 49));
            first_chunk[addr_len] = static_cast<uint8_t>(pad_len >> 8);
            first_chunk[addr_len + 1] = static_cast<uint8_t>(pad_len & 0xFF);
            std::memset(first_chunk + addr_len + 2, 0, pad_len);
            const size_t first_chunk_len = addr_len + 2 + pad_len;

            uint8_t hdr_plain[11];
            hdr_plain[0] = 0;  // StreamType::Client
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

            // Optional EIH chain (`EncryptedWriter::with_identity` in shadowsocks-rust).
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

            // Clear receive timeout for steady-state TCP stream reads.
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
        if (::getentropy(&client_session_id, sizeof(client_session_id)) != 0) {
            ::close(udp_fd);
            throw OpenError(OpenError::Kind::Transport);
        }

        return std::make_shared<Ss2022UdpLandingStream>(udp_fd, method, ukey, id_keys,
                                                        client_session_id, destination);
    };
}

}  // namespace kerlico
