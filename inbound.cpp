#include "inbound.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

namespace {

constexpr size_t kMaxWriteChunk = 0x3FFF;
constexpr int kLandingTimeoutMs = 10'000;

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void set_socket_nosigpipe(int fd, bool tcp) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (tcp) {
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }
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

// Reads `length` bytes. Sets `clean_eof = true` iff EOF occurred before byte 0.
bool read_exact_eof(int fd, uint8_t* buffer, size_t length, bool& clean_eof) {
    clean_eof = false;
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            clean_eof = (done == 0);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool read_exact(int fd, uint8_t* buffer, size_t length) {
    bool clean_eof = false;
    return read_exact_eof(fd, buffer, length, clean_eof);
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

// ------------------------ Server TCP Stream ---------------------------------

class Ss2022Stream : public InboundStream {
public:
    Ss2022Stream(int fd, Method method, std::vector<uint8_t> key,
                 std::vector<uint8_t> request_salt, std::vector<uint8_t> reply_salt,
                 std::vector<uint8_t> initial_data)
        : fd_(fd),
          method_(method),
          key_(std::move(key)),
          request_salt_(std::move(request_salt)),
          reply_salt_(std::move(reply_salt)),
          read_buf_(std::move(initial_data)) {
        up_ = make_cipher(request_salt_);
        down_ = make_cipher(reply_salt_);
    }

    ~Ss2022Stream() override {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        if (read_pos_ < read_buf_.size()) {
            size_t n = std::min(capacity, read_buf_.size() - read_pos_);
            std::memcpy(buffer, read_buf_.data() + read_pos_, n);
            read_pos_ += n;
            return n;
        }

        uint8_t sealed_len[2 + 16];
        bool clean_eof = false;
        if (!read_exact_eof(fd_, sealed_len, sizeof(sealed_len), clean_eof)) {
            return 0;
        }
        std::vector<uint8_t> len_plain;
        if (!up_->open(up_counter_, sealed_len, sizeof(sealed_len), nullptr, 0, len_plain) ||
            len_plain.size() != 2) {
            return 0;
        }
        up_counter_ += 1;

        uint16_t chunk_len = static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
        if (chunk_len == 0) return 0;

        std::vector<uint8_t> sealed_data(static_cast<size_t>(chunk_len) + 16);
        if (!read_exact(fd_, sealed_data.data(), sealed_data.size())) {
            return 0;
        }
        if (!up_->open(up_counter_, sealed_data.data(), sealed_data.size(), nullptr, 0,
                       read_buf_)) {
            return 0;
        }
        up_counter_ += 1;
        read_pos_ = 0;

        size_t n = std::min(capacity, read_buf_.size());
        std::memcpy(buffer, read_buf_.data(), n);
        read_pos_ = n;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        size_t offset = 0;
        while (offset < length) {
            size_t slice_len = std::min(length - offset, kMaxWriteChunk);
            if (!write_record(data + offset, slice_len)) return offset;
            offset += slice_len;
        }
        return length;
    }

    void report_connect(bool) override {}

private:
    bool write_record(const uint8_t* data, size_t length) {
        if (!header_sent_) {
            header_sent_ = true;
            std::vector<uint8_t> header_plain;
            header_plain.reserve(1 + 8 + request_salt_.size() + 2);
            header_plain.push_back(1);  // StreamType::Server
            uint64_t stamp = now_timestamp();
            for (int i = 0; i < 8; ++i) {
                header_plain.push_back(static_cast<uint8_t>(stamp >> (56 - i * 8)));
            }
            header_plain.insert(header_plain.end(), request_salt_.begin(), request_salt_.end());
            header_plain.push_back(static_cast<uint8_t>(length >> 8));
            header_plain.push_back(static_cast<uint8_t>(length & 0xFF));

            std::vector<uint8_t> sealed_hdr;
            if (!down_->seal(0, header_plain.data(), header_plain.size(), nullptr, 0, sealed_hdr)) {
                return false;
            }
            std::vector<uint8_t> chunk_sealed;
            if (!down_->seal(1, data, length, nullptr, 0, chunk_sealed)) {
                return false;
            }
            down_counter_ = 2;

            std::vector<uint8_t> out;
            out.reserve(reply_salt_.size() + sealed_hdr.size() + chunk_sealed.size());
            out.insert(out.end(), reply_salt_.begin(), reply_salt_.end());
            out.insert(out.end(), sealed_hdr.begin(), sealed_hdr.end());
            out.insert(out.end(), chunk_sealed.begin(), chunk_sealed.end());
            return write_all(fd_, out.data(), out.size());
        }

        uint8_t len_plain[2] = {static_cast<uint8_t>(length >> 8),
                                static_cast<uint8_t>(length & 0xFF)};
        std::vector<uint8_t> sealed_length;
        if (!down_->seal(down_counter_, len_plain, sizeof(len_plain), nullptr, 0, sealed_length)) {
            return false;
        }
        std::vector<uint8_t> sealed_data;
        if (!down_->seal(down_counter_ + 1, data, length, nullptr, 0, sealed_data)) {
            return false;
        }
        down_counter_ += 2;

        std::vector<uint8_t> out;
        out.reserve(sealed_length.size() + sealed_data.size());
        out.insert(out.end(), sealed_length.begin(), sealed_length.end());
        out.insert(out.end(), sealed_data.begin(), sealed_data.end());
        return write_all(fd_, out.data(), out.size());
    }

    std::unique_ptr<AeadCipher> make_cipher(const std::vector<uint8_t>& salt) {
        std::vector<uint8_t> subkey(key_.size());
        derive_subkey(key_.data(), key_.size(), salt.data(), salt.size(), subkey.data());
        return std::make_unique<AeadCipher>(method_.kind, subkey.data(), subkey.size());
    }

    int fd_;
    Method method_;
    std::vector<uint8_t> key_;
    std::vector<uint8_t> request_salt_, reply_salt_;
    std::unique_ptr<AeadCipher> up_, down_;
    uint64_t up_counter_{2};  // 0 = request header, 1 = first chunk already decrypted
    uint64_t down_counter_{0};
    bool header_sent_{false};
    std::vector<uint8_t> read_buf_;
    size_t read_pos_{0};
};

// ------------------------ Server UDP Session & Stream -----------------------

struct ReplayWindow {
    uint64_t max_id{0};
    uint64_t bitmap{0};
    bool initialized{false};

    bool accept(uint64_t pkt_id) {
        if (!initialized) {
            initialized = true;
            max_id = pkt_id;
            bitmap = 1ULL;
            return true;
        }
        if (pkt_id > max_id) {
            uint64_t shift = pkt_id - max_id;
            bitmap = (shift >= 64) ? 1ULL : ((bitmap << shift) | 1ULL);
            max_id = pkt_id;
            return true;
        }
        uint64_t diff = max_id - pkt_id;
        if (diff >= 64) return false;
        uint64_t mask = 1ULL << diff;
        if ((bitmap & mask) != 0) return false;
        bitmap |= mask;
        return true;
    }
};

class Ss2022UdpTargetStream : public InboundStream {
public:
    Ss2022UdpTargetStream() = default;

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait_for(lock, std::chrono::seconds(60),
                        [&] { return !pending_.empty() || closed_; });
        if (pending_.empty()) return 0;
        size_t n = std::min(capacity, pending_.front().size());
        if (n > 0) {
            std::memcpy(buffer, pending_.front().data(), n);
        }
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (on_reply_) on_reply_(data, length);
        return length;
    }

    void push(std::vector<uint8_t> payload) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            pending_.push_back(std::move(payload));
        }
        ready_.notify_all();
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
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
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

struct ClientUdpSession {
    uint64_t client_session_id{0};
    uint64_t server_session_id{0};
    std::atomic<uint64_t> server_packet_id{0};
    std::vector<uint8_t> user_key;
    std::string email;

    std::mutex mutex;
    sockaddr_storage peer{};
    socklen_t peer_len{0};
    ReplayWindow replay;
    std::map<std::string, std::shared_ptr<Ss2022UdpTargetStream>> targets;
};

// ------------------------ Landing Client Streams ----------------------------

class Ss2022TcpLandingStream : public InboundStream {
public:
    Ss2022TcpLandingStream(int fd, Method method, std::vector<uint8_t> user_key,
                           std::vector<uint8_t> request_salt,
                           std::unique_ptr<AeadCipher> up_cipher)
        : fd_(fd),
          method_(method),
          user_key_(std::move(user_key)),
          request_salt_(std::move(request_salt)),
          up_(std::move(up_cipher)) {}

    ~Ss2022TcpLandingStream() override {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        for (;;) {
            if (read_pos_ < read_buf_.size()) {
                size_t n = std::min(capacity, read_buf_.size() - read_pos_);
                std::memcpy(buffer, read_buf_.data() + read_pos_, n);
                read_pos_ += n;
                return n;
            }

            if (!response_header_read_) {
                std::vector<uint8_t> reply_salt(method_.salt_size);
                bool clean_eof = false;
                if (!read_exact_eof(fd_, reply_salt.data(), reply_salt.size(), clean_eof)) {
                    if (clean_eof) return 0;
                    throw OpenError(OpenError::Kind::Transport);
                }

                std::vector<uint8_t> subkey(method_.key_size);
                derive_subkey(user_key_.data(), user_key_.size(), reply_salt.data(),
                              reply_salt.size(), subkey.data());
                down_ = std::make_unique<AeadCipher>(method_.kind, subkey.data(), subkey.size());

                const size_t resp_hdr_plain_len = 1 + 8 + method_.salt_size + 2;
                std::vector<uint8_t> sealed_hdr(resp_hdr_plain_len + 16);
                if (!read_exact(fd_, sealed_hdr.data(), sealed_hdr.size())) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                std::vector<uint8_t> hdr_plain;
                if (!down_->open(0, sealed_hdr.data(), sealed_hdr.size(), nullptr, 0, hdr_plain) ||
                    hdr_plain.size() != resp_hdr_plain_len) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (hdr_plain[0] != 1) {  // StreamType::Server
                    throw OpenError(OpenError::Kind::Transport);
                }
                uint64_t stamp = 0;
                for (int i = 0; i < 8; ++i) stamp = (stamp << 8) | hdr_plain[1 + i];
                if (!timestamp_valid(stamp, now_timestamp())) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (std::memcmp(hdr_plain.data() + 9, request_salt_.data(),
                                request_salt_.size()) != 0) {
                    throw OpenError(OpenError::Kind::Transport);
                }

                uint16_t first_len = static_cast<uint16_t>(
                    (uint16_t(hdr_plain[9 + method_.salt_size]) << 8) |
                    hdr_plain[10 + method_.salt_size]);
                std::vector<uint8_t> sealed_first(static_cast<size_t>(first_len) + 16);
                if (!read_exact(fd_, sealed_first.data(), sealed_first.size())) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                if (!down_->open(1, sealed_first.data(), sealed_first.size(), nullptr, 0,
                                 read_buf_)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                read_pos_ = 0;
                down_counter_ = 2;
                response_header_read_ = true;
                continue;
            }

            uint8_t sealed_len[2 + 16];
            bool clean_eof = false;
            if (!read_exact_eof(fd_, sealed_len, sizeof(sealed_len), clean_eof)) {
                if (clean_eof) return 0;
                throw OpenError(OpenError::Kind::Transport);
            }
            std::vector<uint8_t> len_plain;
            if (!down_->open(down_counter_, sealed_len, sizeof(sealed_len), nullptr, 0,
                             len_plain) ||
                len_plain.size() != 2) {
                throw OpenError(OpenError::Kind::Transport);
            }
            down_counter_ += 1;

            uint16_t chunk_len =
                static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
            if (chunk_len == 0) return 0;

            std::vector<uint8_t> sealed_chunk(static_cast<size_t>(chunk_len) + 16);
            if (!read_exact(fd_, sealed_chunk.data(), sealed_chunk.size())) {
                throw OpenError(OpenError::Kind::Transport);
            }
            if (!down_->open(down_counter_, sealed_chunk.data(), sealed_chunk.size(), nullptr, 0,
                             read_buf_)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            down_counter_ += 1;
            read_pos_ = 0;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        size_t offset = 0;
        while (offset < length) {
            size_t slice_len = std::min(length - offset, kMaxWriteChunk);
            uint8_t len_plain[2] = {static_cast<uint8_t>(slice_len >> 8),
                                    static_cast<uint8_t>(slice_len & 0xFF)};
            std::vector<uint8_t> sealed_len;
            if (!up_->seal(up_counter_, len_plain, sizeof(len_plain), nullptr, 0, sealed_len)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            std::vector<uint8_t> sealed_data;
            if (!up_->seal(up_counter_ + 1, data + offset, slice_len, nullptr, 0, sealed_data)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            up_counter_ += 2;

            std::vector<uint8_t> wire;
            wire.reserve(sealed_len.size() + sealed_data.size());
            wire.insert(wire.end(), sealed_len.begin(), sealed_len.end());
            wire.insert(wire.end(), sealed_data.begin(), sealed_data.end());
            if (!write_all(fd_, wire.data(), wire.size())) {
                throw OpenError(OpenError::Kind::Transport);
            }
            offset += slice_len;
        }
        return length;
    }

private:
    int fd_;
    Method method_;
    std::vector<uint8_t> user_key_;
    std::vector<uint8_t> request_salt_;
    std::unique_ptr<AeadCipher> up_;
    std::unique_ptr<AeadCipher> down_;
    uint64_t up_counter_{2};
    uint64_t down_counter_{0};
    bool response_header_read_{false};
    std::vector<uint8_t> read_buf_;
    size_t read_pos_{0};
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
          destination_(std::move(destination)) {}

    ~Ss2022UdpLandingStream() override {
        if (udp_fd_ >= 0) {
            ::shutdown(udp_fd_, SHUT_RDWR);
            ::close(udp_fd_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        uint8_t raw[65'535];
        for (;;) {
            ssize_t n = ::recv(udp_fd_, raw, sizeof(raw), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
                throw OpenError(OpenError::Kind::Transport);
            }
            if (n == 0) return 0;

            auto parsed =
                open_udp_server_packet(method_, user_key_, raw, static_cast<size_t>(n));
            if (!parsed.has_value()) continue;
            if (parsed->client_session_id != client_session_id_) continue;
            if (!timestamp_valid(parsed->timestamp, now_timestamp())) continue;

            if (has_server_session_ && parsed->server_session_id == server_session_id_) {
                if (!server_replay_.accept(parsed->packet_id)) continue;
            } else {
                has_server_session_ = true;
                server_session_id_ = parsed->server_session_id;
                server_replay_ = ReplayWindow{};
                server_replay_.accept(parsed->packet_id);
            }

            size_t copy_len = std::min(capacity, parsed->payload.size());
            if (copy_len > 0) {
                std::memcpy(buffer, parsed->payload.data(), copy_len);
            }
            return copy_len;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        uint64_t pkt_id = packet_id_.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> wire;
        if (!seal_udp_client_packet(method_, user_key_, identity_keys_, client_session_id_,
                                    pkt_id, now_timestamp(), destination_.host,
                                    destination_.port, data, length, wire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        for (;;) {
            ssize_t n = ::send(udp_fd_, wire.data(), wire.size(), send_flags());
            if (n < 0) {
                if (errno == EINTR) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            return length;
        }
    }

private:
    int udp_fd_;
    Method method_;
    std::vector<uint8_t> user_key_;
    std::vector<std::vector<uint8_t>> identity_keys_;
    uint64_t client_session_id_;
    Destination destination_;
    std::atomic<uint64_t> packet_id_{0};

    bool has_server_session_{false};
    uint64_t server_session_id_{0};
    ReplayWindow server_replay_;
};

}  // namespace

struct Ss2022Inbound::UdpState {
    int udp_fd{-1};
    std::atomic<bool> stopping{false};
    std::mutex sessions_mutex;
    std::map<uint64_t, std::shared_ptr<ClientUdpSession>> sessions;
};

Ss2022Inbound::Ss2022Inbound(std::string tag, Outbound& outbound, Stats& stats,
                             std::string method)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats), method_(std::move(method)) {
    if (auto parsed = parse_method(method_)) cipher_kind_ = *parsed;
}

Ss2022Inbound::~Ss2022Inbound() {
    stopping_.store(true);
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (accept_thread_.joinable()) accept_thread_.join();

    if (udp_state_) {
        udp_state_->stopping.store(true);
        {
            std::lock_guard<std::mutex> lock(udp_state_->sessions_mutex);
            for (auto& [sid, sess] : udp_state_->sessions) {
                (void)sid;
                if (!sess) continue;
                std::lock_guard<std::mutex> slock(sess->mutex);
                for (auto& [tkey, stream] : sess->targets) {
                    (void)tkey;
                    if (stream) stream->close_input();
                }
                sess->targets.clear();
            }
            udp_state_->sessions.clear();
        }
        if (udp_state_->udp_fd >= 0) {
            ::shutdown(udp_state_->udp_fd, SHUT_RDWR);
            ::close(udp_state_->udp_fd);
            udp_state_->udp_fd = -1;
        }
    }
    if (udp_thread_.joinable()) udp_thread_.join();
}

bool Ss2022Inbound::set_server_key(const std::string& key_text) {
    if (cipher_kind_.key_size == 0) return false;
    std::vector<uint8_t> parsed;
    if (!parse_key_material(key_text, cipher_kind_.key_size, parsed)) return false;
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    server_key_ = std::move(parsed);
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
    return true;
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
    return removed;
}

void Ss2022Inbound::serve() {
    while (!stopping_.load()) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load()) break;
            continue;
        }
        set_socket_nosigpipe(fd, /*tcp=*/true);
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
}

void Ss2022Inbound::handle_connection(int fd) {
    size_t salt_size = cipher_kind_.salt_size;
    std::vector<uint8_t> salt(salt_size);
    if (!read_exact(fd, salt.data(), salt.size())) {
        ::close(fd);
        return;
    }

    constexpr size_t kSealedHeaderLen = 1 + 8 + 2 + 16;  // 27 bytes
    std::vector<uint8_t> initial_bytes(kSealedHeaderLen);
    if (!read_exact(fd, initial_bytes.data(), initial_bytes.size())) {
        ::close(fd);
        return;
    }

    std::vector<uint8_t> server_key_copy;
    std::map<std::vector<uint8_t>, std::string> accounts_copy;
    std::map<std::array<uint8_t, 16>, std::pair<std::vector<uint8_t>, std::string>> by_hash_copy;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        server_key_copy = server_key_;
        accounts_copy = accounts_;
        by_hash_copy = by_hash_;
    }

    std::vector<uint8_t> plain;
    std::vector<uint8_t> matched_key;
    std::string matched_email;

    // 1. Standard SIP022 single-user / non-EIH handshake attempt.
    {
        std::vector<uint8_t> subkey(cipher_kind_.key_size);
        for (const auto& [key, email] : accounts_copy) {
            derive_subkey(key.data(), key.size(), salt.data(), salt.size(), subkey.data());
            AeadCipher attempt(cipher_kind_.kind, subkey.data(), subkey.size());
            if (attempt.open(0, initial_bytes.data(), initial_bytes.size(), nullptr, 0, plain)) {
                matched_key = key;
                matched_email = email;
                break;
            }
        }
        if (matched_key.empty() && accounts_copy.empty() && !server_key_copy.empty()) {
            derive_subkey(server_key_copy.data(), server_key_copy.size(), salt.data(),
                          salt.size(), subkey.data());
            AeadCipher attempt(cipher_kind_.kind, subkey.data(), subkey.size());
            if (attempt.open(0, initial_bytes.data(), initial_bytes.size(), nullptr, 0, plain)) {
                matched_key = server_key_copy;
                matched_email = "ss2022";
            }
        }
    }

    // 2. Multi-user EIH handshake attempt (AES-128/256-GCM when EIH header is present).
    if (matched_key.empty() && cipher_kind_.supports_eih && !server_key_copy.empty()) {
        uint8_t tail[16];
        if (!read_exact(fd, tail, sizeof(tail))) {
            ::close(fd);
            return;
        }
        // `initial_bytes[0..16]` is the EIH block; `initial_bytes[16..27] || tail[0..16]`
        // is the 27-byte sealed header.
        uint8_t real_sealed[kSealedHeaderLen];
        std::memcpy(real_sealed, initial_bytes.data() + 16, 11);
        std::memcpy(real_sealed + 11, tail, 16);

        std::vector<uint8_t> id_subkey(cipher_kind_.key_size);
        derive_identity_subkey(server_key_copy.data(), server_key_copy.size(), salt.data(),
                               salt.size(), id_subkey.data());
        std::array<uint8_t, 16> user_hash{};
        if (aes_ecb_decrypt_block(id_subkey.data(), id_subkey.size(), initial_bytes.data(),
                                  user_hash.data())) {
            auto it = by_hash_copy.find(user_hash);
            if (it != by_hash_copy.end()) {
                const auto& ukey = it->second.first;
                std::vector<uint8_t> subkey(cipher_kind_.key_size);
                derive_subkey(ukey.data(), ukey.size(), salt.data(), salt.size(), subkey.data());
                AeadCipher attempt(cipher_kind_.kind, subkey.data(), subkey.size());
                if (attempt.open(0, real_sealed, sizeof(real_sealed), nullptr, 0, plain)) {
                    matched_key = ukey;
                    matched_email = it->second.second;
                }
            }
        }
    }

    if (matched_key.empty()) {
        ::close(fd);
        return;
    }

    auto header = parse_header_start(plain);
    if (!header.has_value() || !timestamp_valid(header->timestamp, now_timestamp())) {
        ::close(fd);
        return;
    }

    // Salt replay filter (checked only after authenticating & validating timestamp).
    {
        std::lock_guard<std::mutex> lock(replay_mutex_);
        if (!seen_salts_.insert(salt).second) {
            ::close(fd);
            return;
        }
        if (seen_salts_.size() > 65536) {
            seen_salts_.clear();
            seen_salts_.insert(salt);
        }
    }

    if (header->length == 0) {
        ::close(fd);
        return;
    }
    std::vector<uint8_t> first_sealed(static_cast<size_t>(header->length) + 16);
    if (!read_exact(fd, first_sealed.data(), first_sealed.size())) {
        ::close(fd);
        return;
    }
    std::vector<uint8_t> first_plain;
    {
        std::vector<uint8_t> subkey(cipher_kind_.key_size);
        derive_subkey(matched_key.data(), matched_key.size(), salt.data(), salt.size(),
                      subkey.data());
        AeadCipher request_cipher(cipher_kind_.kind, subkey.data(), subkey.size());
        if (!request_cipher.open(1, first_sealed.data(), first_sealed.size(), nullptr, 0,
                                 first_plain)) {
            ::close(fd);
            return;
        }
    }
    auto request = parse_request(first_plain);
    if (!request.has_value()) {
        ::close(fd);
        return;
    }

    std::vector<uint8_t> reply_salt(salt_size);
    if (::getentropy(reply_salt.data(), reply_salt.size()) != 0) {
        ::close(fd);
        return;
    }

    // `Ss2022Stream` now owns `fd` and closes it on destruction.
    auto stream = std::make_shared<Ss2022Stream>(fd, cipher_kind_, matched_key, salt, reply_salt,
                                                 std::move(request->initial_data));

    Handoff flow{tag_, matched_email,
                 Destination{request->host, request->port, Transport::Tcp}, stream};
    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_, std::nullopt);
}

void Ss2022Inbound::serve_udp() {
    auto state = udp_state_;
    if (!state) return;
    uint8_t buffer[65'535];
    while (!stopping_.load() && !state->stopping.load()) {
        sockaddr_storage from{};
        socklen_t from_len = sizeof(from);
        ssize_t n = ::recvfrom(state->udp_fd, buffer, sizeof(buffer), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n <= 0) {
            if (stopping_.load() || state->stopping.load()) break;
            continue;
        }
        handle_udp_packet(buffer, static_cast<size_t>(n), from, static_cast<uint32_t>(from_len));
    }
}

void Ss2022Inbound::handle_udp_packet(const uint8_t* data, size_t length,
                                      const sockaddr_storage& from, uint32_t from_len) {
    auto state = udp_state_;
    if (!state || state->stopping.load()) return;

    std::vector<uint8_t> server_key_copy;
    std::map<std::vector<uint8_t>, std::string> accounts_copy;
    std::map<std::array<uint8_t, 16>, std::pair<std::vector<uint8_t>, std::string>> by_hash_copy;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        server_key_copy = server_key_;
        accounts_copy = accounts_;
        by_hash_copy = by_hash_;
    }

    std::optional<UdpClientPacket> parsed;
    std::vector<uint8_t> matched_key;
    std::string matched_email;

    for (const auto& [key, email] : accounts_copy) {
        if (auto p = open_udp_client_packet_direct(cipher_kind_, key, data, length)) {
            parsed = std::move(p);
            matched_key = key;
            matched_email = email;
            break;
        }
    }
    if (!parsed.has_value() && accounts_copy.empty() && !server_key_copy.empty()) {
        if (auto p = open_udp_client_packet_direct(cipher_kind_, server_key_copy, data, length)) {
            parsed = std::move(p);
            matched_key = server_key_copy;
            matched_email = "ss2022";
        }
    }
    if (!parsed.has_value() && cipher_kind_.supports_eih && !server_key_copy.empty()) {
        auto eih_res = open_udp_client_packet_eih(
            cipher_kind_, server_key_copy,
            [&](const std::array<uint8_t, 16>& h) -> std::optional<std::vector<uint8_t>> {
                auto it = by_hash_copy.find(h);
                if (it == by_hash_copy.end()) return std::nullopt;
                return it->second.first;
            },
            data, length);
        if (eih_res.has_value()) {
            auto it = by_hash_copy.find(eih_res->first);
            if (it != by_hash_copy.end()) {
                matched_key = it->second.first;
                matched_email = it->second.second;
                parsed = std::move(eih_res->second);
            }
        }
    }

    if (!parsed.has_value() || !timestamp_valid(parsed->timestamp, now_timestamp())) {
        return;
    }

    std::shared_ptr<ClientUdpSession> session;
    {
        std::lock_guard<std::mutex> lock(state->sessions_mutex);
        if (state->stopping.load()) return;
        auto it = state->sessions.find(parsed->client_session_id);
        if (it == state->sessions.end()) {
            if (state->sessions.size() > 16384) {
                state->sessions.clear();
            }
            session = std::make_shared<ClientUdpSession>();
            session->client_session_id = parsed->client_session_id;
            uint64_t sid = 0;
            ::getentropy(&sid, sizeof(sid));
            session->server_session_id = sid;
            session->user_key = matched_key;
            session->email = matched_email;
            state->sessions[parsed->client_session_id] = session;
        } else {
            session = it->second;
            if (session->user_key != matched_key) return;
        }
    }

    std::string target_key = parsed->host + "|" + std::to_string(parsed->port);
    std::shared_ptr<Ss2022UdpTargetStream> stream;
    {
        std::lock_guard<std::mutex> slock(session->mutex);
        if (!session->replay.accept(parsed->packet_id)) return;
        session->peer = from;
        session->peer_len = static_cast<socklen_t>(from_len);

        auto tit = session->targets.find(target_key);
        if (tit == session->targets.end()) {
            stream = std::make_shared<Ss2022UdpTargetStream>();
            Method method_copy = cipher_kind_;
            std::string reply_host = parsed->host;
            uint16_t reply_port = parsed->port;
            stream->set_reply([state, session, method_copy, reply_host, reply_port](
                                  const uint8_t* payload, size_t payload_len) {
                if (state->stopping.load() || state->udp_fd < 0) return;
                uint64_t spkt_id =
                    session->server_packet_id.fetch_add(1, std::memory_order_relaxed);
                std::vector<uint8_t> wire;
                if (!seal_udp_server_packet(method_copy, session->user_key,
                                            session->server_session_id, spkt_id, now_timestamp(),
                                            session->client_session_id, reply_host, reply_port,
                                            payload, payload_len, wire)) {
                    return;
                }
                sockaddr_storage peer_copy{};
                socklen_t peer_len_copy = 0;
                {
                    std::lock_guard<std::mutex> plock(session->mutex);
                    peer_copy = session->peer;
                    peer_len_copy = session->peer_len;
                }
                if (peer_len_copy == 0) return;
                ::sendto(state->udp_fd, wire.data(), wire.size(), send_flags(),
                         reinterpret_cast<const sockaddr*>(&peer_copy), peer_len_copy);
            });
            session->targets[target_key] = stream;

            Handoff flow{tag_, session->email,
                         Destination{parsed->host, parsed->port, Transport::Udp}, stream};
            Outbound* outbound_ptr = &outbound_;
            Stats* stats_ptr = &stats_;
            std::thread([state, session, outbound_ptr, stats_ptr, flow = std::move(flow),
                         target_key]() mutable {
                if (!state->stopping.load()) {
                    std::vector<Rule> no_rules;
                    outbound_ptr->dispatch(std::move(flow), no_rules, OutboundChoice::Default,
                                           *stats_ptr, std::nullopt);
                }
                std::lock_guard<std::mutex> cl(session->mutex);
                auto erase_it = session->targets.find(target_key);
                if (erase_it != session->targets.end()) session->targets.erase(erase_it);
            }).detach();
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

            // Optional EIH chain (`EncryptedWriter::with_identity` in shadowsocks-rust).
            std::vector<uint8_t> eih_bytes;
            if (method.supports_eih && !id_keys.empty()) {
                eih_bytes.reserve(id_keys.size() * 16);
                for (size_t i = 0; i < id_keys.size(); ++i) {
                    const auto& ipsk = id_keys[i];
                    const auto& next_psk = (i + 1 < id_keys.size()) ? id_keys[i + 1] : ukey;
                    std::vector<uint8_t> id_subkey(method.key_size);
                    derive_identity_subkey(ipsk.data(), ipsk.size(), request_salt.data(),
                                           request_salt.size(), id_subkey.data());
                    uint8_t hash16[16];
                    identity_hash16(next_psk.data(), next_psk.size(), hash16);
                    uint8_t eih_blk[16];
                    if (!aes_ecb_encrypt_block(id_subkey.data(), id_subkey.size(), hash16,
                                               eih_blk)) {
                        ::close(fd);
                        throw OpenError(OpenError::Kind::Transport);
                    }
                    eih_bytes.insert(eih_bytes.end(), eih_blk, eih_blk + 16);
                }
            }

            std::vector<uint8_t> up_subkey(method.key_size);
            derive_subkey(ukey.data(), ukey.size(), request_salt.data(), request_salt.size(),
                          up_subkey.data());
            auto up_cipher =
                std::make_unique<AeadCipher>(method.kind, up_subkey.data(), up_subkey.size());

            // Build first payload chunk: [SOCKS_ADDR | padding_len(2 BE, 16..64) | padding].
            // Non-zero padding when initial payload is empty is required by the official
            // SIP022 specification (`ProxyServerStream::handshake` in shadowsocks-rust).
            std::vector<uint8_t> first_chunk;
            if (!encode_socks_address(destination.host, destination.port, first_chunk)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            uint8_t rnd = 32;
            if (::getentropy(&rnd, 1) != 0) rnd = 32;
            uint16_t pad_len = static_cast<uint16_t>(16 + (rnd % 49));
            first_chunk.push_back(static_cast<uint8_t>(pad_len >> 8));
            first_chunk.push_back(static_cast<uint8_t>(pad_len & 0xFF));
            first_chunk.insert(first_chunk.end(), pad_len, 0);

            std::vector<uint8_t> hdr_plain;
            hdr_plain.reserve(11);
            hdr_plain.push_back(0);  // StreamType::Client
            uint64_t stamp = now_timestamp();
            for (int i = 0; i < 8; ++i) {
                hdr_plain.push_back(static_cast<uint8_t>(stamp >> (56 - i * 8)));
            }
            hdr_plain.push_back(static_cast<uint8_t>(first_chunk.size() >> 8));
            hdr_plain.push_back(static_cast<uint8_t>(first_chunk.size() & 0xFF));

            std::vector<uint8_t> sealed_hdr;
            std::vector<uint8_t> sealed_first;
            if (!up_cipher->seal(0, hdr_plain.data(), hdr_plain.size(), nullptr, 0, sealed_hdr) ||
                !up_cipher->seal(1, first_chunk.data(), first_chunk.size(), nullptr, 0,
                                 sealed_first)) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            std::vector<uint8_t> wire;
            wire.reserve(request_salt.size() + eih_bytes.size() + sealed_hdr.size() +
                         sealed_first.size());
            wire.insert(wire.end(), request_salt.begin(), request_salt.end());
            wire.insert(wire.end(), eih_bytes.begin(), eih_bytes.end());
            wire.insert(wire.end(), sealed_hdr.begin(), sealed_hdr.end());
            wire.insert(wire.end(), sealed_first.begin(), sealed_first.end());

            if (!write_all(fd, wire.data(), wire.size())) {
                ::close(fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            // Clear receive timeout for steady-state TCP stream reads.
            struct timeval zero_tv{};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));

            return std::make_shared<Ss2022TcpLandingStream>(
                fd, method, ukey, std::move(request_salt), std::move(up_cipher));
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
        set_socket_timeouts(udp_fd, 3000);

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
