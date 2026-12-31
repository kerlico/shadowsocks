// Verify UDP receive buffer reuse and the TCP relay with a SIP022 client.

#include "inbound.hpp"
#include "ss2022.hpp"
#include "ss_udp_batch.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;
using namespace kerlico::ss2022;

namespace {

void test_udp_batch_reuse() {
    int pair[2];
    assert(::socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    ss_detail::UdpReceiveBatch batch;
    uint8_t next = 1;
    auto visit = [&](const uint8_t* data, size_t size, const sockaddr_storage&, socklen_t) {
        assert(size == 1 && *data == next);
        ++next;
    };

    // A short batch consumes each queued datagram exactly once. Reusing
    // the first slot must deliver only the new payload.
    for (uint8_t value = 1; value <= 2; ++value) {
        assert(::send(pair[0], &value, 1, 0) == 1);
    }
    assert(!batch.receive(pair[1], visit));
    assert(next == 3);
    assert(!batch.receive(pair[1], visit));
    assert(next == 3);
    const uint8_t last = 3;
    assert(::send(pair[0], &last, 1, 0) == 1);
    assert(!batch.receive(pair[1], visit));
    assert(next == 4);
    ::close(pair[0]);
    ::close(pair[1]);
}

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint64_t now_timestamp() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

// The official 128-bit key: 16 bytes, hex-encoded in config.
const char* KEY_HEX = "00112233445566778899aabbccddeeff";

std::vector<uint8_t> key_bytes() {
    std::vector<uint8_t> key;
    const char* p = KEY_HEX;
    for (size_t i = 0; i < 16; ++i) {
        auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        key.push_back(uint8_t((nib(p[2 * i]) << 4) | nib(p[2 * i + 1])));
    }
    return key;
}

// A minimal official-format client for one connection.
class SsClient {
public:
    SsClient(uint16_t port, std::vector<uint8_t> key, uint64_t timestamp)
        : key_(std::move(key)), cipher_kind_(*parse_method("2022-blake3-aes-128-gcm")) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        ::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);

        salt_.resize(cipher_kind_.salt_size);
        ::getentropy(salt_.data(), salt_.size());
        std::vector<uint8_t> subkey(key_.size());
        derive_subkey(key_.data(), key_.size(), salt_.data(), salt_.size(), subkey.data());
        cipher_ = std::make_unique<AeadCipher>(subkey.data(), subkey.size());
        (void)timestamp;
    }

    ~SsClient() { ::close(fd_); }

    int fd() const { return fd_; }

    // Sends salt + sealed header + first chunk (addr | padding 0 | payload).
    bool open(const std::string& host, uint16_t port, uint64_t timestamp,
              const std::vector<uint8_t>& payload) {
        std::vector<uint8_t> header;
        header.push_back(0);
        for (int i = 0; i < 8; ++i) header.push_back(uint8_t(timestamp >> (56 - i * 8)));

        std::vector<uint8_t> chunk;
        chunk.push_back(0x01);
        chunk.push_back(127); chunk.push_back(0); chunk.push_back(0); chunk.push_back(1);
        chunk.push_back(uint8_t(port >> 8)); chunk.push_back(uint8_t(port));
        chunk.push_back(0); chunk.push_back(0);  // padding size 0
        chunk.insert(chunk.end(), payload.begin(), payload.end());
        header.push_back(uint8_t(chunk.size() >> 8));
        header.push_back(uint8_t(chunk.size()));

        std::vector<uint8_t> sealed_header, sealed_chunk;
        if (!cipher_->seal(0, header.data(), header.size(), nullptr, 0, sealed_header)) {
            return false;
        }
        if (!cipher_->seal(1, chunk.data(), chunk.size(), nullptr, 0, sealed_chunk)) {
            return false;
        }

        // Official framing: salt | sealed header | sealed first chunk. The
        // header's length field already covers the first chunk — no extra
        // prefix before it.
        std::vector<uint8_t> out = salt_;
        out.insert(out.end(), sealed_header.begin(), sealed_header.end());
        out.insert(out.end(), sealed_chunk.begin(), sealed_chunk.end());

        size_t done = 0;
        while (done < out.size()) {
            ssize_t n = ::send(fd_, out.data() + done, out.size() - done, 0);
            if (n <= 0) return false;
            done += static_cast<size_t>(n);
        }
        up_counter_ = 2;
        return true;
    }

    // Reads the reply: server salt + sealed(type 1 | timestamp | request
    // salt | length) + sealed chunk; then returns the payload.
    std::vector<uint8_t> read_reply() {
        std::vector<uint8_t> reply_salt(cipher_kind_.salt_size);
        size_t got = 0;
        while (got < reply_salt.size()) {
            ssize_t n = ::recv(fd_, reply_salt.data() + got, reply_salt.size() - got, 0);
            if (n <= 0) return {};
            got += static_cast<size_t>(n);
        }
        std::vector<uint8_t> subkey(key_.size());
        derive_subkey(key_.data(), key_.size(), reply_salt.data(), reply_salt.size(),
                      subkey.data());
        down_ = std::make_unique<AeadCipher>(subkey.data(), subkey.size());

        std::vector<uint8_t> sealed(1 + 8 + salt_.size() + 2 + 16);
        got = 0;
        while (got < sealed.size()) {
            ssize_t n = ::recv(fd_, sealed.data() + got, sealed.size() - got, 0);
            if (n <= 0) return {};
            got += static_cast<size_t>(n);
        }
        std::vector<uint8_t> header;
        if (!down_->open(0, sealed.data(), sealed.size(), nullptr, 0, header)) return {};
        if (header.size() < 1 + 8 + salt_.size() + 2) return {};
        if (header[0] != 1) return {};
        // request salt must equal our salt
        if (std::memcmp(header.data() + 9, salt_.data(), salt_.size()) != 0) return {};
        uint16_t chunk_len = (uint16_t(header[1 + 8 + salt_.size()]) << 8) |
                             header[2 + 8 + salt_.size()];

        std::vector<uint8_t> sealed_chunk(chunk_len + 16);
        got = 0;
        while (got < sealed_chunk.size()) {
            ssize_t n = ::recv(fd_, sealed_chunk.data() + got, sealed_chunk.size() - got, 0);
            if (n <= 0) return {};
            got += static_cast<size_t>(n);
        }
        std::vector<uint8_t> chunk;
        if (!down_->open(1, sealed_chunk.data(), sealed_chunk.size(), nullptr, 0, chunk)) {
            return {};
        }
        down_counter_ = 2;
        return chunk;
    }

    bool send_chunk(const std::vector<uint8_t>& payload) {
        uint8_t len_plain[2] = {uint8_t(payload.size() >> 8), uint8_t(payload.size())};
        std::vector<uint8_t> slen, sdata;
        if (!cipher_->seal(up_counter_, len_plain, 2, nullptr, 0, slen)) return false;
        if (!cipher_->seal(up_counter_ + 1, payload.data(), payload.size(), nullptr, 0, sdata)) {
            return false;
        }
        up_counter_ += 2;
        std::vector<uint8_t> wire = slen;
        wire.insert(wire.end(), sdata.begin(), sdata.end());
        size_t done = 0;
        while (done < wire.size()) {
            ssize_t n = ::send(fd_, wire.data() + done, wire.size() - done, 0);
            if (n <= 0) return false;
            done += static_cast<size_t>(n);
        }
        return true;
    }

    std::vector<uint8_t> read_next_chunk() {
        uint8_t slen[2 + 16];
        size_t got = 0;
        while (got < sizeof(slen)) {
            ssize_t n = ::recv(fd_, slen + got, sizeof(slen) - got, 0);
            if (n <= 0) return {};
            got += static_cast<size_t>(n);
        }
        std::vector<uint8_t> lplain;
        if (!down_->open(down_counter_, slen, sizeof(slen), nullptr, 0, lplain) ||
            lplain.size() != 2) {
            return {};
        }
        down_counter_ += 1;
        uint16_t clen = (uint16_t(lplain[0]) << 8) | lplain[1];
        std::vector<uint8_t> sdata(clen + 16);
        got = 0;
        while (got < sdata.size()) {
            ssize_t n = ::recv(fd_, sdata.data() + got, sdata.size() - got, 0);
            if (n <= 0) return {};
            got += static_cast<size_t>(n);
        }
        std::vector<uint8_t> out;
        if (!down_->open(down_counter_, sdata.data(), sdata.size(), nullptr, 0, out)) return {};
        down_counter_ += 1;
        return out;
    }

private:
    int fd_{-1};
    std::vector<uint8_t> key_;
    Method cipher_kind_{};
    std::vector<uint8_t> salt_;
    std::unique_ptr<AeadCipher> cipher_;
    std::unique_ptr<AeadCipher> down_;
    uint64_t up_counter_{0};
    uint64_t down_counter_{0};
};

uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 8) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

}  // namespace

int main() {
    test_udp_batch_reuse();
    uint16_t echo_port = start_echo();
    uint16_t ss_port = free_port();

    Stats stats;
    Outbound outbound;
    Ss2022Inbound inbound("ss-node", outbound, stats, "2022-blake3-aes-128-gcm");
    inbound.add_user({"alice@example", KEY_HEX});
    assert(inbound.listen("127.0.0.1", ss_port));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    auto key = key_bytes();

    // A correct handshake relays through the echo.
    {
        SsClient client(ss_port, key, 0);
        const std::vector<uint8_t> payload = {'p', 'i', 'n', 'g'};
        assert(client.open("127.0.0.1", echo_port, now_timestamp(), payload));

        // The reply arrives sealed; use the client's read path.
        struct timeval reply_timeout{5, 0};
        ::setsockopt(client.fd(), SOL_SOCKET, SO_RCVTIMEO, &reply_timeout,
                     sizeof reply_timeout);
        auto reply = client.read_reply();
        assert(reply == payload);

        const std::vector<uint8_t> second = {'p', 'o', 'n', 'g', '2'};
        assert(client.send_chunk(second));
        assert(client.read_next_chunk() == second);
    }

    // A stale timestamp (90s old) is rejected: the connection dies with no
    // reply at all.
    {
        SsClient client(ss_port, key, 0);
        assert(client.open("127.0.0.1", echo_port, now_timestamp() - 90, {'x'}));
        struct timeval tv{1, 0};
        ::setsockopt(client.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        uint8_t byte;
        assert(::recv(client.fd(), &byte, 1, 0) <= 0);
    }

    // A wrong key never authenticates.
    {
        std::vector<uint8_t> wrong = key;
        wrong[0] ^= 1;
        SsClient client(ss_port, wrong, 0);
        assert(client.open("127.0.0.1", echo_port, now_timestamp(), {'x'}));
        struct timeval tv{1, 0};
        ::setsockopt(client.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        uint8_t byte;
        assert(::recv(client.fd(), &byte, 1, 0) <= 0);
    }

    std::printf("ss2022 inbound end-to-end tests ok\n");
    return 0;
}
