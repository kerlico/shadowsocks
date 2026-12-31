#include "inbound.hpp"
#include "ss_accounts.hpp"
#include "ss_io.hpp"
#include "ss_stream_io.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

using namespace ss_detail;

namespace {

constexpr int kHandshakeTimeoutMs = 15'000;
constexpr int kSteadyIdleTimeoutMs = 300'000;
constexpr int kSteadyRecvSliceMs = 30'000;
constexpr int64_t kSteadyIdleTimeoutSec = 300;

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
                        ? ::send(target_fd, init_iov[0].iov_base, init_iov[0].iov_len, io_send_flags())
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
            last_io_sec_.store(steady_sec_now(), std::memory_order_relaxed);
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
            uint64_t stamp = wall_sec_now();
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
    std::atomic<int64_t> last_io_sec_{steady_sec_now()};
    Ss2022Inbound* owner_{nullptr};
    std::shared_ptr<ss_detail::SsRelayReactor> reactor_;
};

}  // namespace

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
    if (!header.has_value() || !timestamp_valid(header->timestamp, wall_sec_now())) {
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

}  // namespace kerlico
