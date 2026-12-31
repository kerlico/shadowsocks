// Repeated shutdown with blocked accepts, incomplete handshakes and UDP reads.
#include "inbound.hpp"
#include "handshake_pool.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <mutex>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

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

static std::atomic<bool> fail_pool_spawn{false};

static void check_pool_spawn() {
    if (fail_pool_spawn.exchange(false)) {
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
}

static void check_worker_pool_shutdown() {
    // 1. Spawn failure with zero live workers MUST throw without leaving the task queued.
    {
        ss_detail::HandshakeWorkerPool pool;
        pool.before_spawn_for_test = check_pool_spawn;
        std::atomic<int> ran{0};

        fail_pool_spawn = true;
        bool threw = false;
        try {
            (void)pool.dispatch([&] { ran.fetch_add(1, std::memory_order_relaxed); });
        } catch (const std::system_error&) {
            threw = true;
        }
        assert(threw);
        assert(ran.load() == 0);

        // Next dispatch succeeds and executes only its own task (ran == 1, not 2).
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        assert(pool.dispatch([&] {
            ran.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lock(mu);
            done = true;
            cv.notify_all();
        }));
        {
            std::unique_lock<std::mutex> lock(mu);
            cv.wait(lock, [&] { return done; });
        }
        assert(ran.load() == 1);
        pool.shutdown();
        assert(!pool.dispatch([&] { ran.fetch_add(10, std::memory_order_relaxed); }));
        assert(ran.load() == 1);
    }

    // 2. Spawn failure when >= 1 live warm worker already exists MUST fall back cleanly
    //    to the existing live worker without throwing (so caller never double-closes an FD).
    {
        ss_detail::HandshakeWorkerPool pool;
        pool.before_spawn_for_test = check_pool_spawn;

        std::mutex mu;
        std::condition_variable cv;
        bool worker1_entered = false;
        bool release_worker1 = false;
        int completed = 0;

        assert(pool.dispatch([&] {
            std::unique_lock<std::mutex> lock(mu);
            worker1_entered = true;
            cv.notify_all();
            cv.wait(lock, [&] { return release_worker1; });
            ++completed;
            cv.notify_all();
        }));
        {
            std::unique_lock<std::mutex> lock(mu);
            cv.wait(lock, [&] { return worker1_entered; });
        }

        // Worker 1 is busy; spawning Worker 2 fails, so Task 2 queues onto Worker 1 without throwing.
        fail_pool_spawn = true;
        assert(pool.dispatch([&] {
            std::lock_guard<std::mutex> lock(mu);
            ++completed;
            cv.notify_all();
        }));
        assert(!fail_pool_spawn.load());

        {
            std::unique_lock<std::mutex> lock(mu);
            release_worker1 = true;
            cv.notify_all();
            cv.wait(lock, [&] { return completed == 2; });
        }
        pool.shutdown();
    }

    // 3. Concurrent `dispatch` (spanning warm workers + detached overflow > 24 workers)
    //    racing directly against concurrent `shutdown()` calls: every accepted task must
    //    finish before `shutdown()` returns, with zero post-shutdown execution or crashes.
    for (int round = 0; round < 20; ++round) {
        ss_detail::HandshakeWorkerPool pool;
        std::atomic<int> accepted{0};
        std::atomic<int> finished{0};
        std::atomic<bool> shutdown_returned{false};
        std::atomic<bool> post_shutdown_ran{false};

        std::vector<std::thread> producers;
        producers.reserve(8);
        for (int p = 0; p < 8; ++p) {
            producers.emplace_back([&, p] {
                for (int k = 0; k < 10; ++k) {
                    const bool ok = pool.dispatch([&, p, k] {
                        if ((p + k) % 3 == 0) {
                            std::this_thread::sleep_for(std::chrono::microseconds(250));
                        }
                        if (shutdown_returned.load(std::memory_order_acquire)) {
                            post_shutdown_ran.store(true, std::memory_order_release);
                        }
                        finished.fetch_add(1, std::memory_order_acq_rel);
                    });
                    if (ok) accepted.fetch_add(1, std::memory_order_acq_rel);
                }
            });
        }

        std::thread stopper1([&] {
            std::this_thread::sleep_for(std::chrono::microseconds(300));
            pool.shutdown();
        });
        std::thread stopper2([&] {
            std::this_thread::sleep_for(std::chrono::microseconds(350));
            pool.shutdown();
        });

        stopper1.join();
        stopper2.join();
        shutdown_returned.store(true, std::memory_order_release);
        for (auto& t : producers) t.join();

        assert(!post_shutdown_ran.load(std::memory_order_acquire));
        assert(finished.load(std::memory_order_acquire) ==
               accepted.load(std::memory_order_acquire));
    }
}

int main() {
    Stats stats;
    Outbound outbound;
    const int initial = descriptor_count();
    check_worker_pool_shutdown();
    assert(descriptor_count() == initial);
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
