#include "inbound.hpp"

#include <openssl/base64.h>

#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <unistd.h>

namespace kerlico {

using namespace ss2022;

namespace {

bool read_exact(int fd, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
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

bool parse_hex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(uint8_t((hi << 4) | lo));
    }
    return true;
}

bool parse_key_material(const std::string& text, size_t expected_len, std::vector<uint8_t>& out) {
    if (parse_hex(text, out) && out.size() == expected_len) {
        return true;
    }
    size_t max_len = 0;
    if (EVP_DecodedLength(&max_len, text.size()) == 1 && max_len >= expected_len) {
        std::vector<uint8_t> decoded(max_len);
        size_t actual_len = 0;
        if (EVP_DecodeBase64(decoded.data(), &actual_len, decoded.size(),
                             reinterpret_cast<const uint8_t*>(text.data()), text.size()) == 1 &&
            actual_len == expected_len) {
            decoded.resize(actual_len);
            out = std::move(decoded);
            return true;
        }
    }
    return false;
}

// 2022 chunk cap (MAX_PACKET_SIZE in the official code).
constexpr size_t MAX_CHUNK = 0x3FFF;

}  // namespace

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
    }
    if (accept_thread_.joinable()) accept_thread_.join();
}

bool Ss2022Inbound::listen(const std::string& address, uint16_t port) {
    if (!parse_method(method_).has_value()) return false;
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1 ||
        ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
        ::listen(listen_fd_, 64) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    accept_thread_ = std::thread([this]() { serve(); });
    return true;
}

bool Ss2022Inbound::add_user(const Ss2022Account& account) {
    std::vector<uint8_t> key;
    if (cipher_kind_.key_size == 0 ||
        !parse_key_material(account.key_hex, cipher_kind_.key_size, key)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    for (auto it = accounts_.begin(); it != accounts_.end();) {
        it = (it->second == account.email) ? accounts_.erase(it) : std::next(it);
    }
    accounts_[key] = account.email;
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
    return removed;
}

void Ss2022Inbound::serve() {
    while (!stopping_.load()) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load()) break;
            continue;
        }
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
}

// The authenticated user flow handed to the outbound module. `read` returns
// one decrypted uplink chunk; `write` seals one downlink chunk. The uplink
// and downlink use separate ciphers (request salt / reply salt) exactly as
// the official CryptoStream does.
class Ss2022Stream : public InboundStream {
public:
    Ss2022Stream(int fd, std::vector<uint8_t> key, std::vector<uint8_t> request_salt,
                 std::vector<uint8_t> reply_salt, std::vector<uint8_t> initial_data)
        : fd_(fd), key_(std::move(key)), request_salt_(std::move(request_salt)),
          reply_salt_(std::move(reply_salt)) {
        up_ = make_cipher(request_salt_);
        down_ = make_cipher(reply_salt_);
        if (!initial_data.empty()) pending_.push_back(std::move(initial_data));
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (!pending_.empty()) {
            size_t n = std::min(capacity, pending_.front().size());
            std::memcpy(buffer, pending_.front().data(), n);
            pending_.pop_front();
            return n;
        }
        // Length prefix + tag, then the sealed chunk.
        uint8_t frame[2 + 16];
        if (!read_exact(fd_, frame, sizeof frame)) return 0;
        uint16_t length = (uint16_t(frame[0]) << 8) | frame[1];
        if (length == 0 || length > MAX_CHUNK) return 0;
        std::vector<uint8_t> sealed(length + 16);
        if (!read_exact(fd_, sealed.data(), sealed.size())) return 0;

        std::vector<uint8_t> plain;
        if (!up_->open(up_counter_, sealed.data(), sealed.size(), nullptr, 0, plain)) {
            return 0;
        }
        up_counter_ += 1;
        size_t n = std::min(capacity, plain.size());
        std::memcpy(buffer, plain.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        // The very first reply writes the server salt + sealed header
        // (type 1 | timestamp | request_salt | length) as the official
        // EncryptWriteState::AssembleHeader path does.
        if (!header_sent_) {
            header_sent_ = true;
            std::vector<uint8_t> salt = reply_salt_;
            std::vector<uint8_t> header_plain;
            header_plain.push_back(1);  // StreamType::Server
            uint64_t stamp = now_timestamp();
            for (int i = 0; i < 8; ++i) header_plain.push_back(uint8_t(stamp >> (56 - i * 8)));
            header_plain.insert(header_plain.end(), request_salt_.begin(), request_salt_.end());
            header_plain.push_back(uint8_t(length >> 8));
            header_plain.push_back(uint8_t(length));

            std::vector<uint8_t> sealed;
            if (!down_->seal(0, header_plain.data(), header_plain.size(), nullptr, 0, sealed)) {
                return 0;
            }
            std::vector<uint8_t> out = salt;
            out.insert(out.end(), sealed.begin(), sealed.end());

            // Then the first data chunk at counter 1, with no extra prefix
            // (the header already carries this chunk's length).
            std::vector<uint8_t> chunk_sealed;
            if (!down_->seal(1, data, length, nullptr, 0, chunk_sealed)) return 0;
            out.insert(out.end(), chunk_sealed.begin(), chunk_sealed.end());
            down_counter_ = 2;
            if (!write_all(fd_, out.data(), out.size())) return 0;
            return length;
        }

        // AssemblePacket: sealed length prefix, then sealed payload.
        std::vector<uint8_t> length_plain = {uint8_t(length >> 8), uint8_t(length)};
        std::vector<uint8_t> sealed_length;
        if (!down_->seal(down_counter_, length_plain.data(), length_plain.size(), nullptr, 0,
                         sealed_length)) {
            return 0;
        }
        std::vector<uint8_t> sealed_data;
        if (!down_->seal(down_counter_ + 1, data, length, nullptr, 0, sealed_data)) return 0;
        down_counter_ += 2;

        std::vector<uint8_t> out = sealed_length;
        out.insert(out.end(), sealed_data.begin(), sealed_data.end());
        if (!write_all(fd_, out.data(), out.size())) return 0;
        return length;
    }

    void report_connect(bool) override {}

private:
    std::unique_ptr<AeadCipher> make_cipher(const std::vector<uint8_t>& salt) {
        std::vector<uint8_t> subkey(key_.size());
        derive_subkey(key_.data(), key_.size(), salt.data(), salt.size(), subkey.data());
        return std::make_unique<AeadCipher>(subkey.data(), subkey.size());
    }

    int fd_;
    std::vector<uint8_t> key_;
    std::vector<uint8_t> request_salt_, reply_salt_;
    std::unique_ptr<AeadCipher> up_, down_;
    uint64_t up_counter_{0};  // header at 0, first chunk at 1 handled on read
    uint64_t down_counter_{0};
    bool header_sent_{false};
    std::deque<std::vector<uint8_t>> pending_;
};

void Ss2022Inbound::handle_connection(int fd) {
    // Request salt | sealed header (type | timestamp BE | length).
    size_t salt_size = cipher_kind_.salt_size;
    std::vector<uint8_t> salt(salt_size);
    if (!read_exact(fd, salt.data(), salt.size())) {
        ::close(fd);
        return;
    }

    std::vector<uint8_t> sealed_header(1 + 8 + 2 + 16);
    if (!read_exact(fd, sealed_header.data(), sealed_header.size())) {
        ::close(fd);
        return;
    }

    // Try every account key until one authenticates.
    std::vector<uint8_t> plain;
    std::vector<uint8_t> matched_key;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        std::vector<uint8_t> subkey(cipher_kind_.key_size);
        for (const auto& [key, email] : accounts_) {
            derive_subkey(key.data(), key.size(), salt.data(), salt.size(), subkey.data());
            AeadCipher attempt(subkey.data(), subkey.size());
            if (attempt.open(0, sealed_header.data(), sealed_header.size(), nullptr, 0, plain)) {
                matched_key = key;
                (void)email;
                break;
            }
        }
    }
    if (matched_key.empty()) {
        ::close(fd);
        return;
    }

    // Salt replay filter.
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

    auto header = parse_header_start(plain);
    if (!header.has_value()) {
        ::close(fd);
        return;
    }
    uint64_t now = now_timestamp();
    uint64_t stamp = header->timestamp;
    if (now > stamp ? now - stamp > TIMESTAMP_MAX_DIFF
                    : stamp - now > TIMESTAMP_MAX_DIFF) {
        ::close(fd);
        return;
    }

    // First payload chunk: addr | padding | initial data.
    if (header->length == 0 || header->length > MAX_CHUNK) {
        ::close(fd);
        return;
    }
    std::vector<uint8_t> first_sealed(header->length + 16);
    if (!read_exact(fd, first_sealed.data(), first_sealed.size())) {
        ::close(fd);
        return;
    }
    std::vector<uint8_t> first_plain;
    {
        std::vector<uint8_t> subkey(cipher_kind_.key_size);
        derive_subkey(matched_key.data(), matched_key.size(), salt.data(), salt.size(),
                      subkey.data());
        AeadCipher request_cipher(subkey.data(), subkey.size());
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

    // The reply salt: fresh random, per the official AEAD-2022 writer.
    std::vector<uint8_t> reply_salt(salt_size);
    if (::getentropy(reply_salt.data(), reply_salt.size()) != 0) {
        ::close(fd);
        return;
    }

    auto stream = std::make_shared<Ss2022Stream>(fd, matched_key, salt, reply_salt,
                                                 std::move(request->initial_data));

    std::string email;
    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        email = accounts_.at(matched_key);
    }

    Handoff flow{tag_, email, Destination{request->host, request->port, Transport::Tcp},
                 stream};
    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_,
                       std::nullopt);
    ::close(fd);
}

}  // namespace kerlico
