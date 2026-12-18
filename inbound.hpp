#pragma once

/// The ss2022 TCP inbound node: listens, performs the SIP022 handshake
/// (salt + AEAD-2022 header with timestamp check and salt replay filter),
/// then relays length-prefixed chunks toward the outbound module.

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"
#include "ss2022.hpp"

#include <atomic>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct Ss2022Account {
    std::string email;
    std::string key_hex;  // 2022 keys are hex-encoded raw bytes
};

class Ss2022Inbound {
public:
    Ss2022Inbound(std::string tag, Outbound& outbound, Stats& stats,
                  std::string method);
    ~Ss2022Inbound();

    bool listen(const std::string& address, uint16_t port);
    bool add_user(const Ss2022Account& account);
    bool remove_user(const std::string& email);

private:
    void serve();
    void handle_connection(int fd);
    bool handshake(int fd, Destination& destination, std::vector<uint8_t>& initial_data,
                   std::unique_ptr<ss2022::AeadCipher>& cipher);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    std::string method_;
    ss2022::Method cipher_kind_{};
    std::mutex accounts_mutex_;
    std::map<std::vector<uint8_t>, std::string> accounts_;  // key bytes -> email
    // Salt replay filter: recently seen salts are rejected.
    std::mutex replay_mutex_;
    std::set<std::vector<uint8_t>> seen_salts_;
    int listen_fd_{-1};
    std::thread accept_thread_;
    std::atomic<bool> stopping_{false};
};

}  // namespace kerlico
