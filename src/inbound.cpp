#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "inbound.hpp"
#include "handshake_pool.hpp"
#include "ss_accounts.hpp"
#include "ss_io.hpp"
#include "ss_socket.hpp"
#include "ss_udp_batch.hpp"
#include "ss_udp_peer.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

using namespace ss_detail;

namespace {

constexpr size_t kMaxUdpSessionsPerGen = 16384;

constexpr size_t kMaxUdpQueueBytes = 256 * 1024;
constexpr size_t kMaxUdpQueuePackets = 256;
constexpr size_t kMaxUdpTargetsPerSession = 1024;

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

        const int64_t now_sec = steady_sec_now();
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

}  // namespace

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

    // Both receivers can submit work. Stop them before waiting on active_workers_.
    if (accept_thread_.joinable()) accept_thread_.join();
    if (listener >= 0) ::close(listener);
    if (udp_thread_.joinable()) udp_thread_.join();
    stop_.reset();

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

    // Reply callbacks borrow udp_fd until all owner entries have left their shards.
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

void Ss2022Inbound::serve_udp() {
    auto state = udp_state_;
    if (!state) return;

    AlignedRawBuf scratch(65'536);
    uint64_t cached_epoch = 0;
    std::shared_ptr<const AccountSnapshot> cached_snap;
    std::array<uint32_t, 256> peer_user_hints{};

    UdpReceiveBatch batch;

    int64_t last_idle_sweep_sec = steady_sec_now();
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
            maybe_run_maintenance(steady_sec_now());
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
            const uint64_t batch_wall_sec = wall_sec_now();

            const bool full = batch.receive(ufd, [&](const uint8_t* data, size_t length,
                                                     const sockaddr_storage& from, socklen_t from_len) {
                handle_udp_packet(data, length, from, static_cast<uint32_t>(from_len),
                                  scratch.data(), scratch.capacity(), *cached_snap, batch_tp,
                                  batch_steady_sec, batch_wall_sec, peer_user_hints);
            });
            if (!full) break;
            if (stopping_.load(std::memory_order_relaxed) ||
                state->stopping.load(std::memory_order_relaxed)) {
                break;
            }
        }
        maybe_run_maintenance(steady_sec_now());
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
                state->sessions_prev.erase(skey);
                state->sessions_curr.insert_or_assign(skey, session);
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
                                wall_sec_now(), sess->client_session_id, reply_addr_vec.data(),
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
                        (void)::sendto(state->udp_fd, reply_slab.data(), wire_len, io_send_flags(),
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

}  // namespace kerlico
