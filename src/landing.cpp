#include "inbound.hpp"
#include "ss_socket.hpp"
#include "ss_stream_io.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

using namespace ss_detail;

namespace {

constexpr int kLandingTimeoutMs = 10'000;
constexpr int64_t kUdpIdleTimeoutSec = 300;
constexpr int kUdpPollSliceMs = 500;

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
                if (!timestamp_valid(stamp, wall_sec_now())) {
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

    std::atomic<int64_t> last_io_sec_{steady_sec_now()};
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
          last_activity_sec_(steady_sec_now()) {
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
            if (steady_sec_now() - last_activity_sec_.load(std::memory_order_relaxed) >=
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
                last_activity_sec_.store(steady_sec_now(), std::memory_order_relaxed);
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
            if (!timestamp_valid(parsed->timestamp, wall_sec_now())) continue;

            if (!server_replay_.accept(parsed->server_session_id, parsed->packet_id)) {
                continue;
            }

            last_activity_sec_.store(steady_sec_now(), std::memory_order_relaxed);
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
                                             client_session_id_, pkt_id, wall_sec_now(),
                                             destination_.host, destination_.port, data, length,
                                             tx_wire_)) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }
        for (;;) {
            ssize_t n = ::send(udp_fd_, tx_wire_.data(), tx_wire_.size(), io_send_flags());
            if (n < 0) {
                if (errno == EINTR) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            last_activity_sec_.store(steady_sec_now(), std::memory_order_relaxed);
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
            uint64_t stamp = wall_sec_now();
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
