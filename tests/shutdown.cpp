// Repeated shutdown with blocked accepts, incomplete handshakes and UDP reads.
#include "inbound.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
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

int main() {
    Stats stats;
    Outbound outbound;
    const int initial = descriptor_count();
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
