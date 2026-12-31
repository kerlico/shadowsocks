#pragma once

/// Shadowsocks (SIP022 AEAD-2022 & Classic SIP004 AEAD) inbound node
/// (TCP & UDP, IPv4 & IPv6, single-user & multi-user EIH) and landing client dialer.

#include "kerlico/core/domain.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "ss2022.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <vector>

namespace kerlico {

namespace ss_detail {
class SsRelayReactor;
struct HandshakeWorkerPool;
}

struct Ss2022Account {
    std::string email;
    std::string key_hex;  // Classic password, SIP022 raw key (hex/base64), or EIH chain.
};

class Ss2022Inbound {
public:
    Ss2022Inbound(std::string tag, Outbound& outbound, Stats& stats,
                  std::string method);
    ~Ss2022Inbound();

    // Optional server iPSK for multi-user Extensible Identity Headers (EIH).
    bool set_server_key(const std::string& key_text);

    bool listen(const std::string& address, uint16_t port);
    bool listen(const std::string& address, uint16_t port, Transport transport);
    bool listen_udp(const std::string& address, uint16_t port);
    uint16_t bound_port() const;

    bool add_user(const Ss2022Account& account);
    bool remove_user(const std::string& email);

    // Test hook: overrides the Classic SS silent-drain handshake deadline (default 15000ms).
    void set_classic_drain_timeout_ms_for_test(int timeout_ms);

    // Test hook: evicts active UDP sessions while preserving sliding replay state.
    void evict_udp_sessions_for_test();

    // Set before listening to inject listener and worker start failures.
    void set_thread_start_hook_for_test(void (*hook)()) { before_thread_start_ = hook; }

    void untrack_fd(int fd);

private:
    struct AccountSnapshot;
    struct UdpState;

    void rebuild_snapshot_locked();
    std::shared_ptr<const AccountSnapshot> load_snapshot();
    void serve();
    void handle_connection(int fd);
    void serve_udp();
    void handle_udp_packet(const uint8_t* data, size_t length, const sockaddr_storage& from,
                           uint32_t from_len, uint8_t* scratch, size_t scratch_cap,
                           const AccountSnapshot& snap,
                           std::chrono::steady_clock::time_point batch_tp, int64_t batch_steady_sec,
                           uint64_t batch_wall_sec, std::array<uint32_t, 256>& peer_user_hints);
    template <typename Fn>
    bool start_worker(int fd, Fn&& task);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    std::string method_;
    ss2022::Method cipher_kind_{};

    std::mutex accounts_mutex_;
    std::vector<uint8_t> server_key_;
    std::map<std::vector<uint8_t>, std::string> accounts_;  // user key -> email
    std::map<std::array<uint8_t, 16>, std::pair<std::vector<uint8_t>, std::string>> by_hash_;
    std::shared_ptr<const AccountSnapshot> account_snapshot_;
    std::atomic<uint64_t> snapshot_epoch_{1};

    // Independent TCP and UDP replay filters so high-rate UDP traffic cannot
    // evict TCP salts. Classic SS TCP uses a capacity-driven Ping-Pong Bloom
    // filter (no 60s time eviction); SIP022 TCP and Classic SS UDP use 65s
    // 2-generation sliding windows covering the full +-30s validity window.
    std::mutex tcp_replay_mutex_;
    ss2022::SaltReplayFilter tcp_salt_filter_{65536, std::chrono::seconds(65)};
    ss2022::ClassicSaltBloomFilter classic_tcp_salt_filter_;
    std::mutex udp_replay_mutex_;
    ss2022::SaltReplayFilter udp_salt_filter_{65536, std::chrono::seconds(65)};

    std::atomic<int> classic_drain_timeout_ms_{15'000};

    void (*before_thread_start_)(){nullptr};
    StopPipe stop_;
    std::atomic<int> listen_fd_{-1};
    std::thread accept_thread_;

    std::shared_ptr<UdpState> udp_state_;
    std::thread udp_thread_;
    std::shared_ptr<ss_detail::SsRelayReactor> reactor_;
    std::unique_ptr<ss_detail::HandshakeWorkerPool> worker_pool_;

    std::mutex conn_mutex_;
    std::condition_variable conn_cv_;
    std::set<int> active_fds_;
    size_t active_workers_{0};

    std::atomic<bool> stopping_{false};
};

struct Ss2022LandingConfig {
    std::string address;
    uint16_t port{};
    std::string method;
    std::string password;  // Classic password, SIP022 raw key (hex/base64), or EIH chain.
    std::shared_ptr<DnsResolver> dns;
};

LandFn make_ss2022_landing(Ss2022LandingConfig config);

}  // namespace kerlico
