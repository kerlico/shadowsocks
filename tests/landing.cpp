// SS2022 Inbound <-> SS2022 Landing Client end-to-end tests:
// - All 3 SIP022 ciphers:
//     * 2022-blake3-aes-128-gcm (base64 key)
//     * 2022-blake3-aes-256-gcm (base64 key)
//     * 2022-blake3-chacha20-poly1305 (base64 key)
// - Both Transport::Tcp (including >40 KB multi-chunk & partial 2-byte reads,
//   domain ATYP=0x03 preservation) and Transport::Udp (multiple datagrams)
// - Multi-user EIH (`iPSK:uPSK`) over both TCP and UDP
// - IPv6 (`::1`, IPV6_V6ONLY=1) over both TCP and UDP
// - Multi-landing failover on dead port via Outbound.

#include "inbound.hpp"
#include "ss2022.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

// Base64 keys:
// 16-byte:
const char* kKey16A_B64 = "AAECAwQFBgcICQoLDA0ODw==";
const char* kKey16B_B64 = "EBESExQVFhcYGRobHB0eHw==";
const char* kServerKey16_B64 = "ICEiIyQlJicoKSorLC0uLw==";

// 32-byte:
const char* kKey32A_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const char* kKey32B_B64 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const char* kServerKey32_B64 = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";

uint16_t free_port_v4() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t port = ntohs(addr.sin_port);
    ::close(fd);
    return port;
}

bool ipv6_loopback_available() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int yes = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    bool ok = (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    ::close(fd);
    return ok;
}

uint16_t start_tcp_echo_v4(bool close_after_one = false) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(fd, 32) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t port = ntohs(addr.sin_port);

    std::thread([fd, close_after_one]() {
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client, close_after_one]() {
                uint8_t buf[8192];
                for (;;) {
                    ssize_t n = ::recv(client, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buf + done, static_cast<size_t>(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                    if (close_after_one) break;
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_tcp_echo_v6() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(fd, 16) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t port = ntohs(addr.sin6_port);

    std::thread([fd]() {
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buf[4096];
                for (;;) {
                    ssize_t n = ::recv(client, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buf + done, static_cast<size_t>(n) - done, 0);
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

uint16_t start_udp_echo_v4() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t port = ntohs(addr.sin_port);

    std::thread([fd]() {
        uint8_t buf[4096];
        for (;;) {
            sockaddr_in from{};
            socklen_t flen = sizeof(from);
            ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                                   &flen);
            if (n <= 0) break;
            ::sendto(fd, buf, static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_udp_echo_v6() {
    int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t port = ntohs(addr.sin6_port);

    std::thread([fd]() {
        uint8_t buf[4096];
        for (;;) {
            sockaddr_in6 from{};
            socklen_t flen = sizeof(from);
            ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                                   &flen);
            if (n <= 0) break;
            ::sendto(fd, buf, static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
        }
        ::close(fd);
    }).detach();
    return port;
}

void read_all_exact(InboundStream& stream, uint8_t* out, size_t expected) {
    size_t got = 0;
    // Read the first 2 bytes separately to exercise sub-chunk partial read buffering!
    if (expected > 2) {
        size_t n = stream.read(out, 2);
        assert(n > 0 && n <= 2);
        got += n;
    }
    while (got < expected) {
        size_t n = stream.read(out + got, expected - got);
        assert(n > 0);
        got += n;
    }
}

class OneShotUserStream : public InboundStream {
public:
    explicit OneShotUserStream(std::string payload) : payload_(std::move(payload)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (sent_) return 0;
        sent_ = true;
        size_t n = std::min(capacity, payload_.size());
        std::memcpy(buffer, payload_.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        received_.append(reinterpret_cast<const char*>(data), length);
        return length;
    }

    void report_connect(bool ok) override { connected = ok; }

    bool connected{false};
    std::string received_;

private:
    std::string payload_;
    bool sent_{false};
};

void test_cipher_tcp_and_udp(const std::string& method, const std::string& key_b64,
                             uint16_t tcp_echo, uint16_t udp_echo) {
    DnsConfig upstream_dns;
    upstream_dns.hosts["target.ss2022.test"] = {"127.0.0.1"};
    Outbound outbound;
    outbound.set_dns(std::make_shared<DnsResolver>(upstream_dns));
    Stats stats;

    Ss2022Inbound tcp_in("ss-tcp-" + method, outbound, stats, method);
    assert(tcp_in.add_user({"alice@ss", key_b64}));
    assert(tcp_in.listen("127.0.0.1", 0, Transport::Tcp));
    uint16_t tcp_port = tcp_in.bound_port();
    assert(tcp_port != 0);

    Ss2022Inbound udp_in("ss-udp-" + method, outbound, stats, method);
    assert(udp_in.add_user({"alice@ss", key_b64}));
    assert(udp_in.listen_udp("127.0.0.1", 0));
    uint16_t udp_port = udp_in.bound_port();
    assert(udp_port != 0);

    // Cross the SIP022 65535-byte boundary and classic AEAD's 16383-byte
    // boundary. A small follow-up write checks the next pair of counters.
    {
        auto dial_tcp =
            make_ss2022_landing(Ss2022LandingConfig{"127.0.0.1", tcp_port, method, key_b64, nullptr});
        auto stream = dial_tcp(Destination{"target.ss2022.test", tcp_echo, Transport::Tcp});
        assert(stream != nullptr);

        std::vector<uint8_t> big(65535 + 1);
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>((i * 131 + 7) & 0xFF);

        assert(stream->write(big.data(), big.size()) == big.size());
        std::vector<uint8_t> echoed(big.size());
        read_all_exact(*stream, echoed.data(), echoed.size());
        assert(echoed == big);

        // Second distinct write/read round on the same stream (counters 4/5+),
        // reading directly into a large caller buffer (`capacity >= chunk_len`) + half-close.
        const char* follow = "follow-up-chunk-direct-open-to";
        size_t flen = std::strlen(follow);
        assert(stream->write(reinterpret_cast<const uint8_t*>(follow), flen) == flen);
        stream->close_write();
        uint8_t direct_buf[128]{};
        size_t direct_got = 0;
        while (direct_got < flen) {
            size_t n = stream->read(direct_buf + direct_got, sizeof(direct_buf) - direct_got);
            assert(n > 0);
            direct_got += n;
        }
        assert(std::memcmp(direct_buf, follow, flen) == 0);
    }

    // A memory landing supplies one exact write, independent of TCP
    // segmentation at the origin. Each large read opens one response chunk.
    {
        outbound.add_landing_endpoint({"bulk", [](const Destination&) {
            return std::make_shared<OneShotUserStream>(std::string(65536, 'b'));
        }});
        NodeRoute route;
        route.default_choice = OutboundChoice::Landing;
        route.landing_policy = "bulk";
        outbound.set_node_route("ss-tcp-" + method, route);
        auto dial = make_ss2022_landing({"127.0.0.1", tcp_port, method, key_b64, nullptr});
        auto stream = dial(Destination{"target.ss2022.test", tcp_echo, Transport::Tcp});
        const uint8_t request = 1;
        assert(stream && stream->write(&request, 1) == 1);
        const size_t limit = ss2022::parse_method(method)->is_classic() ? 0x3FFF : 0xFFFF;
        std::string received(65536, '\0');
        for (size_t pos = 0; pos < received.size();) {
            const size_t n = stream->read(reinterpret_cast<uint8_t*>(received.data()) + pos,
                                          received.size() - pos);
            assert(n == std::min(limit, received.size() - pos));
            pos += n;
        }
        assert(received == std::string(65536, 'b'));
        stream->close_write();

        // Drain the first maximum-size response and a following frame through
        // tiny application reads after the sender has half-closed.
        auto partial = dial(Destination{"target.ss2022.test", tcp_echo, Transport::Tcp});
        assert(partial && partial->write(&request, 1) == 1);
        partial->close_write();
        uint8_t buf[113];
        size_t total = 0;
        while (size_t n = partial->read(buf, sizeof(buf))) {
            assert(n <= sizeof(buf));
            for (size_t i = 0; i < n; ++i) assert(buf[i] == 'b');
            total += n;
        }
        assert(total == 65536);
    }

    // UDP: multiple datagrams on the same session.
    {
        auto dial_udp =
            make_ss2022_landing(Ss2022LandingConfig{"127.0.0.1", udp_port, method, key_b64, nullptr});
        auto stream = dial_udp(Destination{"target.ss2022.test", udp_echo, Transport::Udp});
        assert(stream != nullptr);

        for (int i = 0; i < 3; ++i) {
            std::string msg = "ss2022-udp-" + method + "-" + std::to_string(i);
            assert(stream->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) ==
                   msg.size());
            uint8_t buf[256]{};
            size_t got = stream->read(buf, sizeof(buf));
            assert(got == msg.size());
            assert(std::memcmp(buf, msg.data(), got) == 0);
        }

        // The receiver may reuse its scratch buffer before queued packets drain.
        // Loopback UDP can reorder, so identify each datagram by its contents.
        uint8_t packet[1200];
        for (int i = 0; i < 8; ++i) {
            std::memset(packet, i, sizeof(packet));
            assert(stream->write(packet, sizeof(packet)) == sizeof(packet));
        }
        bool seen[8]{};
        for (int i = 0; i < 8; ++i) {
            assert(stream->read(packet, sizeof(packet)) == sizeof(packet));
            const unsigned id = packet[0];
            assert(id < 8 && !seen[id]);
            seen[id] = true;
            for (uint8_t value : packet) assert(value == id);
        }
    }

    assert(stats.get("user>>>alice@ss>>>traffic>>>uplink") > 42'000);
}

void test_eih_multiuser(const std::string& method, const std::string& server_b64,
                        const std::string& alice_b64, const std::string& bob_b64,
                        uint16_t tcp_echo, uint16_t udp_echo) {
    Outbound outbound;
    Stats stats;

    Ss2022Inbound tcp_in("eih-tcp-" + method, outbound, stats, method);
    assert(tcp_in.set_server_key(server_b64));
    assert(tcp_in.add_user({"alice@eih", alice_b64}));
    assert(tcp_in.add_user({"bob@eih", bob_b64}));
    assert(tcp_in.listen("127.0.0.1", 0));
    uint16_t tcp_port = tcp_in.bound_port();

    Ss2022Inbound udp_in("eih-udp-" + method, outbound, stats, method);
    assert(udp_in.set_server_key(server_b64));
    assert(udp_in.add_user({"alice@eih", alice_b64}));
    assert(udp_in.add_user({"bob@eih", bob_b64}));
    assert(udp_in.listen_udp("127.0.0.1", 0));
    uint16_t udp_port = udp_in.bound_port();

    // Alice over TCP with EIH (`server_iPSK:alice_uPSK`).
    {
        auto dial = make_ss2022_landing(
            {"127.0.0.1", tcp_port, method, server_b64 + std::string(":") + alice_b64, nullptr});
        auto s = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
        const char* msg = "alice-eih-tcp";
        assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
               std::strlen(msg));
        uint8_t buf[64]{};
        read_all_exact(*s, buf, std::strlen(msg));
        assert(std::memcmp(buf, msg, std::strlen(msg)) == 0);
    }

    // Bob over UDP with EIH (`server_iPSK:bob_uPSK`).
    {
        auto dial = make_ss2022_landing(
            {"127.0.0.1", udp_port, method, server_b64 + std::string(":") + bob_b64, nullptr});
        auto s = dial(Destination{"127.0.0.1", udp_echo, Transport::Udp});
        const char* msg = "bob-eih-udp";
        assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
               std::strlen(msg));
        uint8_t buf[64]{};
        size_t got = s->read(buf, sizeof(buf));
        assert(got == std::strlen(msg));
        assert(std::memcmp(buf, msg, got) == 0);
    }

    assert(stats.get("user>>>alice@eih>>>traffic>>>uplink") >= std::strlen("alice-eih-tcp"));
    assert(stats.get("user>>>bob@eih>>>traffic>>>uplink") >= std::strlen("bob-eih-udp"));

    // Multi-user UDP session isolation (shadowsocks-rust#1516): Alice and Bob use
    // the EXACT SAME client_session_id and packet_id=1 on the same UDP inbound;
    // both MUST be accepted independently with isolated replay windows.
    {
        auto parsed_m = ss2022::parse_method(method);
        assert(parsed_m.has_value());
        std::vector<uint8_t> skey, akey, bkey;
        assert(ss2022::parse_key_material(server_b64, parsed_m->key_size, skey));
        assert(ss2022::parse_key_material(alice_b64, parsed_m->key_size, akey));
        assert(ss2022::parse_key_material(bob_b64, parsed_m->key_size, bkey));

        auto send_and_recv = [&](const std::vector<uint8_t>& ukey, uint64_t shared_sid,
                                 uint64_t pkt_id, const std::string& msg) {
            int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(fd >= 0);
            struct timeval tv{3, 0};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(udp_port);

            uint64_t ts = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            std::vector<uint8_t> wire;
            assert(ss2022::seal_udp_client_packet(
                *parsed_m, ukey, {skey}, shared_sid, pkt_id, ts, "127.0.0.1", udp_echo,
                reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), wire));
            assert(::sendto(fd, wire.data(), wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(wire.size()));
            uint8_t rbuf[2048];
            ssize_t rn = ::recv(fd, rbuf, sizeof(rbuf), 0);
            ::close(fd);
            assert(rn > 0);
            auto opened = ss2022::open_udp_server_packet(*parsed_m, ukey, rbuf,
                                                         static_cast<size_t>(rn));
            assert(opened.has_value());
            assert(opened->client_session_id == shared_sid);
            assert(std::string(opened->payload.begin(), opened->payload.end()) == msg);
        };

        const uint64_t colliding_sid = 0x1122334455667788ULL;
        send_and_recv(akey, colliding_sid, 1, "alice-isolated-udp");
        send_and_recv(bkey, colliding_sid, 1, "bob-isolated-udp");

        // Multi-user EIH strict enforcement (TCP & UDP):
        // 1) Non-EIH request with valid `alice_uPSK` alone (omitting `iPSK`) MUST be rejected
        //    rather than falling back to an O(N) `uPSK` scan.
        // 2) Forged `iPSK` (`bob_uPSK:alice_uPSK`) MUST be rejected.
        // 3) Forged EIH block (bit-flipped EIH or EIH pointing to `bob` with `alice` body)
        //    MUST be rejected in O(1).
        for (const std::string& bad_pw :
             {alice_b64, bob_b64 + std::string(":") + alice_b64, server_b64}) {
            auto bad_dial =
                make_ss2022_landing({"127.0.0.1", tcp_port, method, bad_pw, nullptr});
            auto s = bad_dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            const uint8_t probe = 0x55;
            (void)s->write(&probe, 1);
            bool rejected = false;
            try {
                uint8_t out_b = 0;
                if (s->read(&out_b, 1) == 0) rejected = true;
            } catch (const OpenError&) {
                rejected = true;
            }
            assert(rejected);
        }

        // Raw TCP forged EIH: valid `iPSK` encrypting `bob`'s identity hash while the
        // header/body are sealed under `alice`'s `uPSK` (and bit-flipped EIH block).
        for (int variant = 0; variant < 2; ++variant) {
            std::vector<uint8_t> salt(parsed_m->salt_size, static_cast<uint8_t>(0x31 + variant));
            uint8_t id_subkey[32];
            ss2022::derive_identity_subkey(skey.data(), skey.size(), salt.data(), salt.size(),
                                           id_subkey);
            uint8_t bob_hash[16];
            ss2022::identity_hash16(bkey.data(), bkey.size(), bob_hash);
            uint8_t eih_blk[16];
            assert(ss2022::aes_ecb_encrypt_block(id_subkey, parsed_m->key_size, bob_hash, eih_blk));
            if (variant == 1) {
                uint8_t alice_hash[16];
                ss2022::identity_hash16(akey.data(), akey.size(), alice_hash);
                assert(ss2022::aes_ecb_encrypt_block(id_subkey, parsed_m->key_size, alice_hash,
                                                     eih_blk));
                eih_blk[0] ^= 0x80;  // Corrupt EIH ciphertext block
            }

            uint8_t alice_sub[32];
            ss2022::derive_subkey(akey.data(), akey.size(), salt.data(), salt.size(), alice_sub);
            ss2022::AeadCipher aead(parsed_m->kind, alice_sub, akey.size());

            uint64_t ts = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            uint8_t addr_buf[ss2022::MAX_ENCODED_SOCKS_ADDR_LEN];
            size_t alen = ss2022::encode_socks_address_to("127.0.0.1", tcp_echo, addr_buf);
            std::vector<uint8_t> chunk(alen + 2 + 3);
            std::memcpy(chunk.data(), addr_buf, alen);
            chunk[alen] = 0;
            chunk[alen + 1] = 0;
            std::memcpy(chunk.data() + alen + 2, "bad", 3);

            uint8_t hdr_plain[11]{};
            hdr_plain[0] = 0;
            for (int i = 0; i < 8; ++i) hdr_plain[1 + i] = static_cast<uint8_t>(ts >> (56 - i * 8));
            hdr_plain[9] = static_cast<uint8_t>(chunk.size() >> 8);
            hdr_plain[10] = static_cast<uint8_t>(chunk.size() & 0xFF);

            std::vector<uint8_t> wire(salt.size() + 16 + (11 + 16) + (chunk.size() + 16));
            std::memcpy(wire.data(), salt.data(), salt.size());
            std::memcpy(wire.data() + salt.size(), eih_blk, 16);
            assert(aead.seal_to(0, hdr_plain, 11, nullptr, 0, wire.data() + salt.size() + 16));
            assert(aead.seal_to(1, chunk.data(), chunk.size(), nullptr, 0,
                                wire.data() + salt.size() + 16 + 27));

            int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(cfd >= 0);
            struct timeval tv{1, 0};
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(tcp_port);
            assert(::connect(cfd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0);
            assert(::send(cfd, wire.data(), wire.size(), 0) ==
                   static_cast<ssize_t>(wire.size()));
            uint8_t rbyte = 0;
            assert(::recv(cfd, &rbyte, 1, 0) <= 0);
            ::close(cfd);
        }

        // UDP forged / omitted EIH packets MUST all be silently dropped.
        {
            int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(fd >= 0);
            struct timeval tv{0, 150000};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(udp_port);
            uint64_t ts = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const uint8_t msg[] = "forged-eih";

            // (a) Omitted EIH (direct `alice_uPSK` packet without `iPSK`).
            std::vector<uint8_t> non_eih_wire;
            assert(ss2022::seal_udp_client_packet(*parsed_m, akey, {}, 0x7788ULL, 1, ts,
                                                  "127.0.0.1", udp_echo, msg, sizeof(msg) - 1,
                                                  non_eih_wire));
            assert(::sendto(fd, non_eih_wire.data(), non_eih_wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(non_eih_wire.size()));
            uint8_t rbuf[256];
            assert(::recv(fd, rbuf, sizeof(rbuf), 0) < 0);

            // (b) Wrong `iPSK` (`bob_uPSK` used as `iPSK` with `alice_uPSK` payload).
            std::vector<uint8_t> wrong_ipsk_wire;
            assert(ss2022::seal_udp_client_packet(*parsed_m, akey, {bkey}, 0x7789ULL, 1, ts,
                                                  "127.0.0.1", udp_echo, msg, sizeof(msg) - 1,
                                                  wrong_ipsk_wire));
            assert(::sendto(fd, wrong_ipsk_wire.data(), wrong_ipsk_wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(wrong_ipsk_wire.size()));
            assert(::recv(fd, rbuf, sizeof(rbuf), 0) < 0);

            // (c) Bit-flipped EIH block on an otherwise valid `server_iPSK:alice_uPSK` packet.
            std::vector<uint8_t> tampered_eih_wire;
            assert(ss2022::seal_udp_client_packet(*parsed_m, akey, {skey}, 0x778AULL, 1, ts,
                                                  "127.0.0.1", udp_echo, msg, sizeof(msg) - 1,
                                                  tampered_eih_wire));
            tampered_eih_wire[16] ^= 0xFF;
            assert(::sendto(fd, tampered_eih_wire.data(), tampered_eih_wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(tampered_eih_wire.size()));
            assert(::recv(fd, rbuf, sizeof(rbuf), 0) < 0);
            ::close(fd);
        }
    }
}

}  // namespace

int main() {
    const uint16_t tcp_echo = start_tcp_echo_v4(false);
    const uint16_t tcp_echo_oneshot = start_tcp_echo_v4(true);
    const uint16_t udp_echo = start_udp_echo_v4();

    // 1. All 3 SIP022 ciphers over TCP + UDP with base64 keys.
    test_cipher_tcp_and_udp("2022-blake3-aes-128-gcm", kKey16A_B64, tcp_echo, udp_echo);
    test_cipher_tcp_and_udp("2022-blake3-aes-256-gcm", kKey32A_B64, tcp_echo, udp_echo);
    test_cipher_tcp_and_udp("2022-blake3-chacha20-poly1305", kKey32A_B64, tcp_echo, udp_echo);

    // 1b. All 3 Classic Shadowsocks AEAD (SIP004) ciphers over TCP + UDP + multi-user + replay!
    test_cipher_tcp_and_udp("aes-128-gcm", "classic-pass-128", tcp_echo, udp_echo);
    test_cipher_tcp_and_udp("aes-256-gcm", "classic-pass-256", tcp_echo, udp_echo);
    test_cipher_tcp_and_udp("chacha20-ietf-poly1305", "classic-pass-chacha", tcp_echo, udp_echo);

    // Multi-user classic SS AEAD + silent drain + coalescing + reflection + replay isolation.
    {
        Outbound out;
        Stats stats;
        Ss2022Inbound tcp_in("ss-classic-multi-tcp", out, stats, "aes-256-gcm");
        tcp_in.set_classic_drain_timeout_ms_for_test(250);
        assert(tcp_in.add_user({"alice@ss", "alice-secret-pw"}));
        assert(tcp_in.add_user({"bob@ss", "bob-secret-pw"}));
        // Duplicate key assigned to a different email MUST be rejected (not clobber alice).
        assert(!tcp_in.add_user({"charlie@ss", "alice-secret-pw"}));
        // Re-adding the same email with its own key remains allowed.
        assert(tcp_in.add_user({"alice@ss", "alice-secret-pw"}));
        assert(tcp_in.listen("127.0.0.1", 0, Transport::Tcp));
        assert(tcp_in.listen_udp("127.0.0.1", tcp_in.bound_port()));

        Ss2022Inbound udp_in("ss-classic-multi-udp", out, stats, "chacha20-ietf-poly1305");
        assert(udp_in.add_user({"alice@ss", "alice-udp-pw"}));
        assert(udp_in.add_user({"bob@ss", "bob-udp-pw"}));
        assert(udp_in.listen_udp("127.0.0.1", 0));

        // Both Alice and Bob authenticate independently on TCP.
        for (const auto& [pw, msg] : std::vector<std::pair<std::string, std::string>>{
                 {"alice-secret-pw", "hello-alice-classic"},
                 {"bob-secret-pw", "hello-bob-classic"}}) {
            auto dial = make_ss2022_landing({"127.0.0.1", tcp_in.bound_port(), "aes-256-gcm", pw,
                                             nullptr});
            auto s = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            assert(s->write(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()) ==
                   msg.size());
            std::vector<uint8_t> buf(msg.size());
            read_all_exact(*s, buf.data(), buf.size());
            assert(std::string(buf.begin(), buf.end()) == msg);
        }
        assert(stats.get("user>>>alice@ss>>>traffic>>>uplink") >= 19);
        assert(stats.get("user>>>bob@ss>>>traffic>>>uplink") >= 17);

        // Fix 1: Classic SS auth failure MUST silently drain until deadline (no immediate
        // SO_LINGER(0) RST oracle at the 34B/50B boundary) and close cleanly on EOF.
        {
            int pfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(pfd >= 0);
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(tcp_in.bound_port());
            assert(::connect(pfd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0);
            uint8_t bad_probe[50];
            std::memset(bad_probe, 0x42, sizeof(bad_probe));
            auto t0 = std::chrono::steady_clock::now();
            assert(::send(pfd, bad_probe, sizeof(bad_probe), 0) == 50);
            uint8_t rx[16];
            ssize_t rn = ::recv(pfd, rx, sizeof(rx), 0);
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            ::close(pfd);
            // Must return clean EOF (0), not ECONNRESET, and must have drained >= 180ms.
            assert(rn == 0);
            assert(elapsed_ms >= 180);
        }
        // Peer closing write half ends silent drain promptly without waiting full deadline.
        {
            auto bad_dial = make_ss2022_landing(
                {"127.0.0.1", tcp_in.bound_port(), "aes-256-gcm", "wrong-pw", nullptr});
            auto s = bad_dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            s->close_write();
            auto t0 = std::chrono::steady_clock::now();
            uint8_t b[16];
            assert(s->read(b, sizeof(b)) == 0);
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            assert(elapsed_ms < 200);
        }

        // Start the reader during classic coalescing, then exceed loopback's
        // socket windows in one write. The echo must drain concurrently.
        {
            // Prepare the payload before the test's 250 ms handshake deadline starts.
            std::vector<uint8_t> data(32 * 1024 * 1024);
            for (size_t i = 0; i < data.size(); ++i) data[i] = uint8_t(i * 131 + 7);
            auto dial = make_ss2022_landing(
                {"127.0.0.1", tcp_in.bound_port(), "aes-256-gcm", "alice-secret-pw", nullptr});
            auto s = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            assert(s);
            std::thread writer([&] {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                assert(s->write(data.data(), data.size()) == data.size());
                s->close_write();
            });
            uint8_t buf[16384];
            for (size_t offset = 0; offset < data.size();) {
                const size_t n = s->read(buf, sizeof(buf));
                assert(n > 0 && n <= data.size() - offset);
                assert(std::memcmp(data.data() + offset, buf, n) == 0);
                offset += n;
            }
            writer.join();
        }

        // Fix 2a: Classic SS landing MUST coalesce SOCKS5_ADDR + first payload into chunk 0
        // (single first wire packet rather than isolated address-only packet).
        {
            int cap_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(cap_lfd >= 0);
            int yes = 1;
            ::setsockopt(cap_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in cap_addr{};
            cap_addr.sin_family = AF_INET;
            cap_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(cap_lfd, reinterpret_cast<sockaddr*>(&cap_addr), sizeof(cap_addr)) == 0);
            assert(::listen(cap_lfd, 4) == 0);
            socklen_t cap_len = sizeof(cap_addr);
            assert(::getsockname(cap_lfd, reinterpret_cast<sockaddr*>(&cap_addr), &cap_len) == 0);
            uint16_t cap_port = ntohs(cap_addr.sin_port);

            std::vector<uint8_t> first_wire_pkt;
            std::thread cap_thread([cap_lfd, &first_wire_pkt]() {
                int cfd = ::accept(cap_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    uint8_t buf[2048];
                    ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                    if (n > 0) first_wire_pkt.assign(buf, buf + n);
                    ::close(cfd);
                }
                ::close(cap_lfd);
            });

            auto dial = make_ss2022_landing(
                {"127.0.0.1", cap_port, "aes-256-gcm", "alice-secret-pw", nullptr});
            auto s = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            const std::string http_req = "GET /coalesce HTTP/1.1\r\n\r\n";
            assert(s->write(reinterpret_cast<const uint8_t*>(http_req.data()), http_req.size()) ==
                   http_req.size());
            cap_thread.join();

            // Expected single chunk0: salt(32) + sealed_len(18) + addr(7) + payload(26) + tag(16) = 99B.
            const size_t expected_wire = 32 + 18 + 7 + http_req.size() + 16;
            assert(first_wire_pkt.size() == expected_wire);
            auto cm = *ss2022::parse_method("aes-256-gcm");
            std::vector<uint8_t> key;
            std::vector<std::vector<uint8_t>> unused;
            assert(ss2022::parse_password_keys(cm, "alice-secret-pw", key, unused));
            uint8_t subkey[32];
            assert(ss2022::derive_classic_subkey(key.data(), key.size(), first_wire_pkt.data(), 32,
                                                 subkey));
            ss2022::AeadCipher dec(cm.kind, subkey, key.size());
            uint8_t len_plain[2];
            assert(dec.open_to(0, first_wire_pkt.data() + 32, 18, nullptr, 0, len_plain));
            uint16_t chunk0_len = static_cast<uint16_t>((uint16_t(len_plain[0]) << 8) | len_plain[1]);
            assert(chunk0_len == 7 + http_req.size());
        }

        // Fix 2b: Server-first protocol (SSH/SMTP banner) over Classic SS landing MUST NOT deadlock.
        {
            int srv_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(srv_lfd >= 0);
            int yes = 1;
            ::setsockopt(srv_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in srv_addr{};
            srv_addr.sin_family = AF_INET;
            srv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(srv_lfd, reinterpret_cast<sockaddr*>(&srv_addr), sizeof(srv_addr)) == 0);
            assert(::listen(srv_lfd, 4) == 0);
            socklen_t srv_len = sizeof(srv_addr);
            assert(::getsockname(srv_lfd, reinterpret_cast<sockaddr*>(&srv_addr), &srv_len) == 0);
            uint16_t srv_port = ntohs(srv_addr.sin_port);

            const std::string banner = "SSH-2.0-KerlicoBanner\r\n";
            std::thread srv_thread([srv_lfd, banner]() {
                int cfd = ::accept(srv_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    (void)::send(cfd, banner.data(), banner.size(), 0);
                    ::close(cfd);
                }
                ::close(srv_lfd);
            });

            auto dial = make_ss2022_landing(
                {"127.0.0.1", tcp_in.bound_port(), "aes-256-gcm", "alice-secret-pw", nullptr});
            auto s = dial(Destination{"127.0.0.1", srv_port, Transport::Tcp});
            std::vector<uint8_t> got(banner.size());
            read_all_exact(*s, got.data(), got.size());
            assert(std::string(got.begin(), got.end()) == banner);
            srv_thread.join();
        }

        // Fix 3: Classic SS TCP replay rejected, and TCP/UDP replay filters are independent!
        {
            auto cm = *ss2022::parse_method("aes-256-gcm");
            std::vector<uint8_t> key;
            std::vector<std::vector<uint8_t>> unused;
            assert(ss2022::parse_password_keys(cm, "alice-secret-pw", key, unused));

            // Construct a deterministic Classic SS TCP request with a fixed salt.
            std::vector<uint8_t> fixed_salt(32, 0x77);
            uint8_t subkey[32];
            assert(ss2022::derive_classic_subkey(key.data(), key.size(), fixed_salt.data(), 32,
                                                 subkey));
            ss2022::AeadCipher enc(cm.kind, subkey, key.size());
            uint8_t addr_buf[ss2022::MAX_ENCODED_SOCKS_ADDR_LEN];
            size_t alen = ss2022::encode_socks_address_to("127.0.0.1", tcp_echo, addr_buf);
            const std::string payload = "tcp-replay-payload";
            std::vector<uint8_t> chunk0(alen + payload.size());
            std::memcpy(chunk0.data(), addr_buf, alen);
            std::memcpy(chunk0.data() + alen, payload.data(), payload.size());
            uint8_t len_p[2] = {static_cast<uint8_t>(chunk0.size() >> 8),
                                static_cast<uint8_t>(chunk0.size() & 0xFF)};
            std::vector<uint8_t> tcp_wire(32 + 18 + chunk0.size() + 16);
            std::memcpy(tcp_wire.data(), fixed_salt.data(), 32);
            assert(enc.seal_to(0, len_p, 2, nullptr, 0, tcp_wire.data() + 32));
            assert(enc.seal_to(1, chunk0.data(), chunk0.size(), nullptr, 0, tcp_wire.data() + 50));

            // First, send a valid UDP packet on the SAME inbound using the EXACT SAME salt:
            // this inserts `fixed_salt` into `udp_salt_filter_` ONLY.
            {
                std::vector<uint8_t> udp_wire(32 + chunk0.size() + 16);
                std::memcpy(udp_wire.data(), fixed_salt.data(), 32);
                uint8_t uaddr[ss2022::MAX_ENCODED_SOCKS_ADDR_LEN];
                size_t ualen = ss2022::encode_socks_address_to("127.0.0.1", udp_echo, uaddr);
                std::vector<uint8_t> uplain(ualen + 4);
                std::memcpy(uplain.data(), uaddr, ualen);
                std::memcpy(uplain.data() + ualen, "ping", 4);
                udp_wire.resize(32 + uplain.size() + 16);
                assert(enc.seal_to(0, uplain.data(), uplain.size(), nullptr, 0,
                                   udp_wire.data() + 32));
                int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
                assert(ufd >= 0);
                struct timeval tv{1, 0};
                ::setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                sockaddr_in udst{};
                udst.sin_family = AF_INET;
                udst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                udst.sin_port = htons(tcp_in.bound_port());
                assert(::sendto(ufd, udp_wire.data(), udp_wire.size(), 0,
                                reinterpret_cast<sockaddr*>(&udst), sizeof(udst)) ==
                       static_cast<ssize_t>(udp_wire.size()));
                uint8_t urx[256];
                assert(::recv(ufd, urx, sizeof(urx), 0) > 0);
                ::close(ufd);
            }

            // Now send the TCP handshake with `fixed_salt`: MUST succeed (independent TCP filter!).
            auto run_tcp_wire = [&]() -> ssize_t {
                int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(cfd >= 0);
                sockaddr_in dst{};
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                dst.sin_port = htons(tcp_in.bound_port());
                assert(::connect(cfd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0);
                assert(::send(cfd, tcp_wire.data(), tcp_wire.size(), 0) ==
                       static_cast<ssize_t>(tcp_wire.size()));
                ::shutdown(cfd, SHUT_WR);
                uint8_t rbuf[256];
                ssize_t n = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                ::close(cfd);
                return n;
            };
            assert(run_tcp_wire() > 0);
            // Replaying the exact same TCP handshake MUST be rejected (0 bytes EOF)!
            assert(run_tcp_wire() == 0);
        }

        // Fix 4: Reflection attack (server echoes client's own request_salt + stream back)
        // MUST be rejected by Ss2022TcpLandingStream for both Classic SS and SIP022!
        for (const auto& [m_name, m_key] : std::vector<std::pair<std::string, std::string>>{
                 {"aes-256-gcm", "alice-secret-pw"},
                 {"2022-blake3-aes-256-gcm", kKey32A_B64}}) {
            auto dial = make_ss2022_landing({"127.0.0.1", tcp_echo, m_name, m_key, nullptr});
            auto s = dial(Destination{"127.0.0.1", 80, Transport::Tcp});
            const uint8_t msg[] = "reflect-me";
            assert(s->write(msg, sizeof(msg) - 1) == sizeof(msg) - 1);
            bool rejected = false;
            try {
                uint8_t rx[64];
                (void)s->read(rx, sizeof(rx));
            } catch (const OpenError&) {
                rejected = true;
            }
            assert(rejected);
        }

        // Classic UDP salt replay: replaying the exact same wire packet must be dropped!
        {
            auto cm = *ss2022::parse_method("chacha20-ietf-poly1305");
            std::vector<uint8_t> key;
            std::vector<std::vector<uint8_t>> unused;
            assert(ss2022::parse_password_keys(cm, "alice-udp-pw", key, unused));
            const uint8_t payload[] = "classic-replay-test";
            std::vector<uint8_t> wire;
            assert(ss2022::seal_classic_udp_packet(cm, key, "127.0.0.1", udp_echo, payload,
                                                   sizeof(payload) - 1, wire));
            int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(fd >= 0);
            struct timeval tv{0, 400000};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(udp_in.bound_port());
            assert(::sendto(fd, wire.data(), wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(wire.size()));
            uint8_t rbuf[512];
            ssize_t rn1 = ::recv(fd, rbuf, sizeof(rbuf), 0);
            assert(rn1 > 0);
            // Replay exact same packet: server must silently drop it!
            assert(::sendto(fd, wire.data(), wire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
                   static_cast<ssize_t>(wire.size()));
            ssize_t rn2 = ::recv(fd, rbuf, sizeof(rbuf), 0);
            ::close(fd);
            assert(rn2 < 0);
        }
    }

    // 2. Multi-user EIH (`iPSK:uPSK`) for AES-128-GCM and AES-256-GCM over TCP + UDP.
    test_eih_multiuser("2022-blake3-aes-128-gcm", kServerKey16_B64, kKey16A_B64, kKey16B_B64,
                       tcp_echo, udp_echo);
    test_eih_multiuser("2022-blake3-aes-256-gcm", kServerKey32_B64, kKey32A_B64, kKey32B_B64,
                       tcp_echo, udp_echo);

    // 3. Multi-landing failover on dead port via Outbound.
    {
        Outbound upstream_out;
        Stats upstream_stats;
        Ss2022Inbound upstream("ss-live", upstream_out, upstream_stats,
                               "2022-blake3-chacha20-poly1305");
        assert(upstream.add_user({"u@live", kKey32A_B64}));
        assert(upstream.listen("127.0.0.1", 0));
        uint16_t live_port = upstream.bound_port();
        uint16_t dead_port = free_port_v4();

        Outbound mid_out;
        mid_out.add_landing_endpoint(
            {"dead-ss", make_ss2022_landing({"127.0.0.1", dead_port,
                                             "2022-blake3-chacha20-poly1305", kKey32A_B64,
                                             nullptr})});
        mid_out.add_landing_endpoint(
            {"live-ss", make_ss2022_landing({"127.0.0.1", live_port,
                                             "2022-blake3-chacha20-poly1305", kKey32A_B64,
                                             nullptr})});
        mid_out.add_landing_policy({"ss-pool", {"dead-ss", "live-ss"}});
        mid_out.set_default_landing_policy("ss-pool");

        auto user = std::make_shared<OneShotUserStream>("ss2022-failover-ok");
        Handoff flow{"entry", "u@entry",
                     Destination{"127.0.0.1", tcp_echo_oneshot, Transport::Tcp}, user};
        Stats mid_stats;
        assert(mid_out.dispatch(std::move(flow), {}, OutboundChoice::Landing, mid_stats,
                                std::nullopt));
        assert(user->connected);
        assert(user->received_ == "ss2022-failover-ok");
        assert(mid_stats.get("outbound>>>landing>>>endpoint>>>live-ss>>>traffic>>>uplink") ==
               std::strlen("ss2022-failover-ok"));
    }

    // 4. IPv6 (`::1`, IPV6_V6ONLY=1) TCP + UDP inbound & landing.
    if (ipv6_loopback_available()) {
        const uint16_t echo6_tcp = start_tcp_echo_v6();
        const uint16_t echo6_udp = start_udp_echo_v6();

        Outbound out6;
        Stats stats6;
        Ss2022Inbound tcp6("ss-v6-tcp", out6, stats6, "2022-blake3-chacha20-poly1305");
        assert(tcp6.add_user({"v6@ss", kKey32A_B64}));
        assert(tcp6.listen("::1", 0, Transport::Tcp));

        Ss2022Inbound udp6("ss-v6-udp", out6, stats6, "2022-blake3-aes-256-gcm");
        assert(udp6.add_user({"v6@ss", kKey32B_B64}));
        assert(udp6.listen_udp("::1", 0));

        {
            auto dial = make_ss2022_landing(
                {"::1", tcp6.bound_port(), "2022-blake3-chacha20-poly1305", kKey32A_B64, nullptr});
            auto s = dial(Destination{"::1", echo6_tcp, Transport::Tcp});
            const char* msg = "ss2022-ipv6-tcp";
            assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
                   std::strlen(msg));
            uint8_t buf[64]{};
            read_all_exact(*s, buf, std::strlen(msg));
            assert(std::memcmp(buf, msg, std::strlen(msg)) == 0);
        }
        {
            auto dial = make_ss2022_landing(
                {"::1", udp6.bound_port(), "2022-blake3-aes-256-gcm", kKey32B_B64, nullptr});
            auto s = dial(Destination{"::1", echo6_udp, Transport::Udp});
            const char* msg = "ss2022-ipv6-udp";
            assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
                   std::strlen(msg));
            uint8_t buf[64]{};
            size_t got = s->read(buf, sizeof(buf));
            assert(got == std::strlen(msg));
            assert(std::memcmp(buf, msg, got) == 0);
        }
    }

    // 5. Reactor native adoption: HTTP Host sniffing (`PrebufferedStream` `initial_uplink`),
    //    exact `Stats` byte accounting, 2 MiB slow-peer backpressure, 2-hop TCP/UDP chaining,
    //    8 KiB + oversize UDP `EMSGSIZE` survival, and dynamic `remove_user`.
    {
        uint16_t large_udp_echo = 0;
        {
            int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(ufd >= 0);
            int buf_sz = 1024 * 1024;
            (void)::setsockopt(ufd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
            (void)::setsockopt(ufd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(ufd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
            socklen_t alen = sizeof(addr);
            assert(::getsockname(ufd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
            large_udp_echo = ntohs(addr.sin_port);
            std::thread([ufd]() {
                std::vector<uint8_t> buf(65'535);
                for (;;) {
                    sockaddr_in from{};
                    socklen_t flen = sizeof(from);
                    ssize_t n = ::recvfrom(ufd, buf.data(), buf.size(), 0,
                                           reinterpret_cast<sockaddr*>(&from), &flen);
                    if (n <= 0) break;
                    (void)::sendto(ufd, buf.data(), static_cast<size_t>(n), 0,
                                   reinterpret_cast<sockaddr*>(&from), flen);
                }
                ::close(ufd);
            }).detach();
        }

        for (const auto& [m_name, m_key] : std::vector<std::pair<std::string, std::string>>{
                 {"2022-blake3-aes-128-gcm", kKey16A_B64},
                 {"aes-256-gcm", "classic-reactor-pw"}}) {
            Outbound out;
            NodeRoute sniff_route;
            sniff_route.sniff = true;
            sniff_route.rules.push_back(
                Rule{{"domain:blocked.reactor.invalid"}, OutboundChoice::Landing, "nonexistent"});
            out.set_node_route("sniff-" + m_name, sniff_route);

            Stats st;
            Ss2022Inbound node("sniff-" + m_name, out, st, m_name);
            assert(node.add_user({"sniff@ss", m_key}));
            assert(node.listen("127.0.0.1", 0, Transport::Tcp));
            assert(node.listen_udp("127.0.0.1", 0));

            // 5a. Sniffed HTTP request + trailing payload over adopted TCP + exact byte stats.
            auto dial_tcp =
                make_ss2022_landing({"127.0.0.1", node.bound_port(), m_name, m_key, nullptr});
            {
                auto s = dial_tcp(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
                const std::string req =
                    "GET / adopted HTTP/1.1\r\nHost: allowed.reactor.test\r\n\r\nBODY-1234567890";
                assert(s->write(reinterpret_cast<const uint8_t*>(req.data()), req.size()) ==
                       req.size());
                s->close_write();
                std::vector<uint8_t> echoed(req.size());
                read_all_exact(*s, echoed.data(), echoed.size());
                assert(std::string(echoed.begin(), echoed.end()) == req);
            }
            // Wait briefly for reactor shard downlink stats update before checking exact match.
            for (int w = 0; w < 50; ++w) {
                if (st.get("user>>>sniff@ss>>>traffic>>>downlink") == 69) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            assert(st.get("user>>>sniff@ss>>>traffic>>>uplink") == 69);
            assert(st.get("user>>>sniff@ss>>>traffic>>>downlink") == 69);

            // 5b. 2 MiB delayed-reader transfer exercising ContiguousByteRing high/low watermarks.
            {
                std::vector<uint8_t> bulk(2 * 1024 * 1024);
                for (size_t i = 0; i < bulk.size(); ++i) {
                    bulk[i] = static_cast<uint8_t>((i * 73 + 19) & 0xFF);
                }
                auto s = dial_tcp(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
                std::thread writer([&]() {
                    assert(s->write(bulk.data(), bulk.size()) == bulk.size());
                    s->close_write();
                });
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
                std::vector<uint8_t> got(bulk.size());
                size_t pos = 0;
                while (pos < got.size()) {
                    size_t n = s->read(got.data() + pos, std::min<size_t>(32768, got.size() - pos));
                    assert(n > 0);
                    pos += n;
                }
                writer.join();
                assert(got == bulk);
            }
        }

        // 5c. 2-hop chain (Entry Inbound -> Landing -> Exit Inbound -> Native TCP & UDP)
        //     + 8192 B UDP datagram + 32000 B oversize EMSGSIZE survival + remove_user.
        Outbound exit_out;
        Stats exit_stats;
        Ss2022Inbound exit_tcp("exit-tcp", exit_out, exit_stats, "2022-blake3-chacha20-poly1305");
        assert(exit_tcp.add_user({"hop@exit", kKey32A_B64}));
        assert(exit_tcp.listen("127.0.0.1", 0, Transport::Tcp));

        Ss2022Inbound exit_udp("exit-udp", exit_out, exit_stats, "aes-128-gcm");
        assert(exit_udp.add_user({"hop@exit", "exit-classic-udp"}));
        assert(exit_udp.listen_udp("127.0.0.1", 0));

        Outbound entry_out;
        entry_out.add_landing_endpoint(
            {"to-exit-tcp", make_ss2022_landing({"127.0.0.1", exit_tcp.bound_port(),
                                                 "2022-blake3-chacha20-poly1305", kKey32A_B64,
                                                 nullptr})});
        entry_out.add_landing_endpoint(
            {"to-exit-udp", make_ss2022_landing({"127.0.0.1", exit_udp.bound_port(), "aes-128-gcm",
                                                 "exit-classic-udp", nullptr})});
        NodeRoute rt_tcp;
        rt_tcp.default_choice = OutboundChoice::Landing;
        rt_tcp.landing_policy = "to-exit-tcp";
        entry_out.set_node_route("entry-tcp", rt_tcp);

        NodeRoute rt_udp;
        rt_udp.default_choice = OutboundChoice::Landing;
        rt_udp.landing_policy = "to-exit-udp";
        entry_out.set_node_route("entry-udp", rt_udp);

        Stats entry_stats;
        Ss2022Inbound entry_tcp("entry-tcp", entry_out, entry_stats, "aes-128-gcm");
        assert(entry_tcp.add_user({"hop@entry", "entry-classic-tcp"}));
        assert(entry_tcp.listen("127.0.0.1", 0, Transport::Tcp));

        Ss2022Inbound entry_udp("entry-udp", entry_out, entry_stats, "2022-blake3-aes-128-gcm");
        assert(entry_udp.add_user({"hop@entry", kKey16A_B64}));
        assert(entry_udp.listen_udp("127.0.0.1", 0));

        {
            auto dial = make_ss2022_landing(
                {"127.0.0.1", entry_tcp.bound_port(), "aes-128-gcm", "entry-classic-tcp", nullptr});
            auto s = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            std::vector<uint8_t> payload(70'000, 0x5C);
            assert(s->write(payload.data(), payload.size()) == payload.size());
            s->close_write();
            std::vector<uint8_t> rx(payload.size());
            read_all_exact(*s, rx.data(), rx.size());
            assert(rx == payload);
        }
        {
            auto dial = make_ss2022_landing({"127.0.0.1", entry_udp.bound_port(),
                                             "2022-blake3-aes-128-gcm", kKey16A_B64, nullptr});
            auto s = dial(Destination{"127.0.0.1", large_udp_echo, Transport::Udp});
            std::vector<uint8_t> d8k(8192);
            for (size_t i = 0; i < d8k.size(); ++i) d8k[i] = static_cast<uint8_t>((i * 29) & 0xFF);
            assert(s->write(d8k.data(), d8k.size()) == d8k.size());
            std::vector<uint8_t> rx8k(8192);
            assert(s->read(rx8k.data(), rx8k.size()) == d8k.size());
            assert(rx8k == d8k);

            // Direct adopted UDP oversize datagram (> macOS 9216B maxdgram -> EMSGSIZE) must
            // not tear down the association for a subsequent normal datagram.
            auto direct_dial = make_ss2022_landing({"127.0.0.1", exit_udp.bound_port(),
                                                    "aes-128-gcm", "exit-classic-udp", nullptr});
            auto ds = direct_dial(Destination{"127.0.0.1", large_udp_echo, Transport::Udp});
            const char* ping1 = "before-oversize";
            assert(ds->write(reinterpret_cast<const uint8_t*>(ping1), std::strlen(ping1)) ==
                   std::strlen(ping1));
            uint8_t pbuf[64]{};
            assert(ds->read(pbuf, sizeof(pbuf)) == std::strlen(ping1));

            // Inject an oversize encrypted packet straight to `exit_udp`'s listening port if OS
            // permits local send, then verify `ds` still echoes normal datagrams cleanly.
            auto cm = *ss2022::parse_method("aes-128-gcm");
            std::vector<uint8_t> ekey;
            std::vector<std::vector<uint8_t>> unused;
            assert(ss2022::parse_password_keys(cm, "exit-classic-udp", ekey, unused));
            std::vector<uint8_t> huge_plain(32'000, 0x33), huge_wire;
            assert(ss2022::seal_classic_udp_packet(cm, ekey, "127.0.0.1", large_udp_echo,
                                                   huge_plain.data(), huge_plain.size(),
                                                   huge_wire));
            int raw_ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(raw_ufd >= 0);
            int big_snd = 65536;
            (void)::setsockopt(raw_ufd, SOL_SOCKET, SO_SNDBUF, &big_snd, sizeof(big_snd));
            sockaddr_in edst{};
            edst.sin_family = AF_INET;
            edst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            edst.sin_port = htons(exit_udp.bound_port());
            (void)::sendto(raw_ufd, huge_wire.data(), huge_wire.size(), 0,
                           reinterpret_cast<const sockaddr*>(&edst), sizeof(edst));
            ::close(raw_ufd);

            const char* ping2 = "after-oversize-ok";
            assert(ds->write(reinterpret_cast<const uint8_t*>(ping2), std::strlen(ping2)) ==
                   std::strlen(ping2));
            std::vector<uint8_t> rx2(65'535);
            size_t got2 = ds->read(rx2.data(), rx2.size());
            if (got2 == huge_plain.size()) {
                // On Linux where loopback allows 32 KB UDP datagrams, drain the huge echo too.
                got2 = ds->read(rx2.data(), rx2.size());
            }
            assert(got2 == std::strlen(ping2));
            assert(std::memcmp(rx2.data(), ping2, got2) == 0);
        }

        // Dynamic user removal revokes future handshakes immediately via atomic snapshot epoch.
        assert(exit_tcp.remove_user("hop@exit"));
        assert(!exit_tcp.remove_user("hop@exit"));
        {
            auto revoked = make_ss2022_landing({"127.0.0.1", exit_tcp.bound_port(),
                                                "2022-blake3-chacha20-poly1305", kKey32A_B64,
                                                nullptr});
            auto s = revoked(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            const uint8_t b = 0x41;
            (void)s->write(&b, 1);
            bool failed = false;
            try {
                uint8_t out_b = 0;
                if (s->read(&out_b, 1) == 0) failed = true;
            } catch (const OpenError&) {
                failed = true;
            }
            assert(failed);
        }
    }

    // 6. SIP022 UDP replay return-address hijack defense + UDP session eviction replay
    //    persistence across the 60s SIP022 timestamp window & immediate `UdpFlow` retirement.
    {
        auto count_open_fds = []() {
            int count = 0;
            for (int fd = 0; fd < 1024; ++fd) {
                if (::fcntl(fd, F_GETFD) != -1 || errno != EBADF) ++count;
            }
            return count;
        };

        // Controlled UDP origin socket so we can push asynchronous downlink packets
        // AFTER a spoofed-source replay attempt without sending any new legitimate uplink.
        int origin_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(origin_fd >= 0);
        struct timeval origin_tv{0, 200000};
        ::setsockopt(origin_fd, SOL_SOCKET, SO_RCVTIMEO, &origin_tv, sizeof(origin_tv));
        sockaddr_in origin_addr{};
        origin_addr.sin_family = AF_INET;
        origin_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        origin_addr.sin_port = 0;
        assert(::bind(origin_fd, reinterpret_cast<sockaddr*>(&origin_addr), sizeof(origin_addr)) ==
               0);
        socklen_t origin_len = sizeof(origin_addr);
        assert(::getsockname(origin_fd, reinterpret_cast<sockaddr*>(&origin_addr), &origin_len) ==
               0);
        const uint16_t origin_port = ntohs(origin_addr.sin_port);

        Outbound out;
        Stats st;
        Ss2022Inbound sip_udp("sip-hijack-udp", out, st, "2022-blake3-aes-128-gcm");
        assert(sip_udp.set_server_key(kServerKey16_B64));
        assert(sip_udp.add_user({"alice@udp", kKey16A_B64}));
        assert(sip_udp.listen_udp("127.0.0.1", 0));

        auto m128 = *ss2022::parse_method("2022-blake3-aes-128-gcm");
        std::vector<uint8_t> skey, akey;
        assert(ss2022::parse_key_material(kServerKey16_B64, 16, skey));
        assert(ss2022::parse_key_material(kKey16A_B64, 16, akey));

        int legit_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        int spoof_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(legit_fd >= 0 && spoof_fd >= 0);
        struct timeval legit_tv{1, 0};
        struct timeval spoof_tv{0, 150000};
        ::setsockopt(legit_fd, SOL_SOCKET, SO_RCVTIMEO, &legit_tv, sizeof(legit_tv));
        ::setsockopt(spoof_fd, SOL_SOCKET, SO_RCVTIMEO, &spoof_tv, sizeof(spoof_tv));

        sockaddr_in bind_loop{};
        bind_loop.sin_family = AF_INET;
        bind_loop.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(::bind(legit_fd, reinterpret_cast<sockaddr*>(&bind_loop), sizeof(bind_loop)) == 0);
        assert(::bind(spoof_fd, reinterpret_cast<sockaddr*>(&bind_loop), sizeof(bind_loop)) == 0);

        sockaddr_in ss_dst{};
        ss_dst.sin_family = AF_INET;
        ss_dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ss_dst.sin_port = htons(sip_udp.bound_port());

        const int fds_baseline = count_open_fds();
        const uint64_t sid = 0xCAFEBABE55667788ULL;
        const uint64_t now_ts = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());

        // Step 6a: Legitimate client sends packet_id=100 -> establishes session & adopted UdpFlow.
        std::vector<uint8_t> pkt100;
        const std::string msg100 = "legit-uplink-100";
        assert(ss2022::seal_udp_client_packet(
            m128, akey, {skey}, sid, 100, now_ts, "127.0.0.1", origin_port,
            reinterpret_cast<const uint8_t*>(msg100.data()), msg100.size(), pkt100));
        assert(::sendto(legit_fd, pkt100.data(), pkt100.size(), 0,
                        reinterpret_cast<const sockaddr*>(&ss_dst), sizeof(ss_dst)) ==
               static_cast<ssize_t>(pkt100.size()));

        uint8_t obuf[512];
        sockaddr_in adopted_flow_addr{};
        socklen_t adopted_flow_len = sizeof(adopted_flow_addr);
        ssize_t on = ::recvfrom(origin_fd, obuf, sizeof(obuf), 0,
                                reinterpret_cast<sockaddr*>(&adopted_flow_addr),
                                &adopted_flow_len);
        assert(on == static_cast<ssize_t>(msg100.size()));
        assert(std::memcmp(obuf, msg100.data(), msg100.size()) == 0);

        const std::string reply1 = "origin-reply-1";
        assert(::sendto(origin_fd, reply1.data(), reply1.size(), 0,
                        reinterpret_cast<const sockaddr*>(&adopted_flow_addr),
                        adopted_flow_len) == static_cast<ssize_t>(reply1.size()));
        uint8_t cbuf[512];
        ssize_t cn = ::recv(legit_fd, cbuf, sizeof(cbuf), 0);
        assert(cn > 0);
        auto dec1 = ss2022::open_udp_server_packet(m128, akey, cbuf, static_cast<size_t>(cn));
        assert(dec1.has_value());
        assert(std::string(dec1->payload.begin(), dec1->payload.end()) == reply1);
        assert(count_open_fds() > fds_baseline);

        // Step 6b: Spoofed UDP source replays the exact captured `pkt100` bytes!
        // Must neither forward uplink to `origin_fd` NOR hijack `session->peer` away from `legit_fd`.
        assert(::sendto(spoof_fd, pkt100.data(), pkt100.size(), 0,
                        reinterpret_cast<const sockaddr*>(&ss_dst), sizeof(ss_dst)) ==
               static_cast<ssize_t>(pkt100.size()));
        assert(::recvfrom(origin_fd, obuf, sizeof(obuf), 0, nullptr, nullptr) < 0);

        // Origin now pushes a second unsolicited reply without `legit_fd` sending anything else:
        // `legit_fd` MUST still receive it, and `spoof_fd` MUST receive nothing!
        const std::string reply2 = "push-after-spoof-replay";
        assert(::sendto(origin_fd, reply2.data(), reply2.size(), 0,
                        reinterpret_cast<const sockaddr*>(&adopted_flow_addr),
                        adopted_flow_len) == static_cast<ssize_t>(reply2.size()));
        assert(::recv(spoof_fd, cbuf, sizeof(cbuf), 0) < 0);
        cn = ::recv(legit_fd, cbuf, sizeof(cbuf), 0);
        assert(cn > 0);
        auto dec2 = ss2022::open_udp_server_packet(m128, akey, cbuf, static_cast<size_t>(cn));
        assert(dec2.has_value());
        assert(std::string(dec2->payload.begin(), dec2->payload.end()) == reply2);

        // Step 6c: Evict UDP sessions (30s session cleanup / capacity eviction) while `now_ts`
        // remains valid in the 60s SIP022 window:
        // - Adopted `UdpFlow` socket MUST be retired immediately (open FDs return to baseline).
        // - Replaying `pkt100` OR sending stale `packet_id=10` (< 100 - 64) MUST still be rejected!
        // - Sending fresh `packet_id=101` on `sid` MUST seamlessly recreate the session and relay.
        sip_udp.evict_udp_sessions_for_test();
        for (int w = 0; w < 100 && count_open_fds() != fds_baseline; ++w) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        assert(count_open_fds() == fds_baseline);

        // Replay `pkt100` after session eviction: rejected!
        assert(::sendto(legit_fd, pkt100.data(), pkt100.size(), 0,
                        reinterpret_cast<const sockaddr*>(&ss_dst), sizeof(ss_dst)) ==
               static_cast<ssize_t>(pkt100.size()));
        assert(::recvfrom(origin_fd, obuf, sizeof(obuf), 0, nullptr, nullptr) < 0);

        // Stale `packet_id=10` (< max_id - 64) sealed fresh with valid `now_ts`: rejected!
        std::vector<uint8_t> pkt10;
        const std::string msg10 = "stale-id-10";
        assert(ss2022::seal_udp_client_packet(
            m128, akey, {skey}, sid, 10, now_ts, "127.0.0.1", origin_port,
            reinterpret_cast<const uint8_t*>(msg10.data()), msg10.size(), pkt10));
        assert(::sendto(legit_fd, pkt10.data(), pkt10.size(), 0,
                        reinterpret_cast<const sockaddr*>(&ss_dst), sizeof(ss_dst)) ==
               static_cast<ssize_t>(pkt10.size()));
        assert(::recvfrom(origin_fd, obuf, sizeof(obuf), 0, nullptr, nullptr) < 0);
        assert(count_open_fds() == fds_baseline);

        // Fresh `packet_id=101` on the same `sid`: accepted!
        std::vector<uint8_t> pkt101;
        const std::string msg101 = "fresh-id-101";
        assert(ss2022::seal_udp_client_packet(
            m128, akey, {skey}, sid, 101, now_ts, "127.0.0.1", origin_port,
            reinterpret_cast<const uint8_t*>(msg101.data()), msg101.size(), pkt101));
        assert(::sendto(legit_fd, pkt101.data(), pkt101.size(), 0,
                        reinterpret_cast<const sockaddr*>(&ss_dst), sizeof(ss_dst)) ==
               static_cast<ssize_t>(pkt101.size()));
        on = ::recvfrom(origin_fd, obuf, sizeof(obuf), 0,
                        reinterpret_cast<sockaddr*>(&adopted_flow_addr), &adopted_flow_len);
        assert(on == static_cast<ssize_t>(msg101.size()));
        assert(std::memcmp(obuf, msg101.data(), msg101.size()) == 0);
        sip_udp.evict_udp_sessions_for_test();
        for (int w = 0; w < 100 && count_open_fds() != fds_baseline; ++w) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        assert(count_open_fds() == fds_baseline);

        // Step 6d: Classic UDP session eviction retires adopted `UdpFlow` AND preserves salt filter.
        {
            Ss2022Inbound cls_udp("cls-evict-udp", out, st, "aes-128-gcm");
            assert(cls_udp.add_user({"alice@cls", "cls-evict-pw"}));
            assert(cls_udp.listen_udp("127.0.0.1", 0));
            const int cls_fds_base = count_open_fds();

            auto cm = *ss2022::parse_method("aes-128-gcm");
            std::vector<uint8_t> ckey;
            std::vector<std::vector<uint8_t>> unused;
            assert(ss2022::parse_password_keys(cm, "cls-evict-pw", ckey, unused));
            std::vector<uint8_t> cwire;
            const uint8_t cmsg[] = "classic-evict-msg";
            assert(ss2022::seal_classic_udp_packet(cm, ckey, "127.0.0.1", origin_port, cmsg,
                                                   sizeof(cmsg) - 1, cwire));
            sockaddr_in cdst{};
            cdst.sin_family = AF_INET;
            cdst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            cdst.sin_port = htons(cls_udp.bound_port());
            assert(::sendto(legit_fd, cwire.data(), cwire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&cdst), sizeof(cdst)) ==
                   static_cast<ssize_t>(cwire.size()));
            assert(::recvfrom(origin_fd, obuf, sizeof(obuf), 0, nullptr, nullptr) ==
                   static_cast<ssize_t>(sizeof(cmsg) - 1));
            assert(count_open_fds() > cls_fds_base);

            cls_udp.evict_udp_sessions_for_test();
            for (int w = 0; w < 100 && count_open_fds() != cls_fds_base; ++w) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            assert(count_open_fds() == cls_fds_base);

            // Replaying `cwire` after Classic UDP session eviction is STILL rejected!
            assert(::sendto(legit_fd, cwire.data(), cwire.size(), 0,
                            reinterpret_cast<const sockaddr*>(&cdst), sizeof(cdst)) ==
                   static_cast<ssize_t>(cwire.size()));
            assert(::recvfrom(origin_fd, obuf, sizeof(obuf), 0, nullptr, nullptr) < 0);
            assert(count_open_fds() == cls_fds_base);
        }

        ::close(legit_fd);
        ::close(spoof_fd);
        ::close(origin_fd);
    }

    std::printf("ss2022 landing, eih, udp, and ipv6 end-to-end tests ok\n");
    return 0;
}
