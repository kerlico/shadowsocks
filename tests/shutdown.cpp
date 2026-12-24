// Repeated shutdown with blocked accepts, incomplete handshakes and UDP reads.
#include "inbound.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <system_error>
#include <thread>
#include <unistd.h>

using namespace kerlico;

static int descriptor_count() {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1 || errno != EBADF) ++count;
    }
    return count;
}

static std::atomic<bool> fail_start{false};
static std::atomic<int> attempts{0};

static void check_start() {
    ++attempts;
    if (fail_start.exchange(false)) {
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
}

static void check_failures(Outbound& outbound, Stats& stats, Transport first) {
    const bool tcp = first == Transport::Tcp;
    const Transport second = tcp ? Transport::Udp : Transport::Tcp;
    Ss2022Inbound node("rollback", outbound, stats, "aes-128-gcm");
    node.set_thread_start_hook_for_test(check_start);
    assert(node.add_user({"test", "test-password"}));
    const int before = descriptor_count();
    fail_start = true;
    assert(!node.listen("127.0.0.1", 0, first));
    assert(node.bound_port() == 0 && descriptor_count() == before);
    assert(node.listen("127.0.0.1", 0, first));
    const uint16_t port = node.bound_port();
    assert(port != 0);
    const int after = descriptor_count();
    fail_start = true;
    assert(!node.listen("127.0.0.1", 0, second));
    assert(node.bound_port() == port && descriptor_count() == after);

    if (tcp) {
        Ss2022Inbound conflict("conflict", outbound, stats, "aes-128-gcm");
        assert(!conflict.listen("127.0.0.1", port));
        assert(descriptor_count() == after);
    }

    // The surviving transport must keep accepting. Fail two consecutive
    // launches on the same UDP target to detect a stale target registration.
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    auto dial = make_ss2022_landing({"127.0.0.1", port, "aes-128-gcm", "test-password", nullptr});
    auto udp = tcp ? nullptr : dial({"127.0.0.1", 12345, Transport::Udp});
    for (int i = 0; i < 2; ++i) {
        const int next = attempts.load() + 1;
        fail_start = true;
        int fd = -1;
        if (tcp) {
            fd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(fd >= 0);
            assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        } else {
            uint8_t byte = 42;
            assert(udp && udp->write(&byte, 1) == 1);
        }
        for (int n = 0; n < 1000 && fail_start.load(); ++n) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        assert(!fail_start && attempts == next);
        if (fd >= 0) ::close(fd);
    }
    assert(node.listen("127.0.0.1", 0, second));
}

int main() {
    Stats stats;
    Outbound outbound;
    const int initial = descriptor_count();
    for (auto transport : {Transport::Tcp, Transport::Udp}) {
        check_failures(outbound, stats, transport);
        assert(descriptor_count() == initial);
    }
    for (int round = 0; round < 12; ++round) {
        auto inbound = std::make_unique<Ss2022Inbound>("stop", outbound, stats,
                                                       "2022-blake3-aes-128-gcm");
        assert(inbound->listen("127.0.0.1", 0));
        assert(inbound->listen_udp("127.0.0.1", 0));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(inbound->bound_port());
        int clients[12];
        for (int& fd : clients) {
            fd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(fd >= 0);
            assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
            assert(::send(fd, "x", 1, 0) == 1);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        inbound.reset();
        for (int fd : clients) ::close(fd);
        assert(descriptor_count() == initial);
    }
}
