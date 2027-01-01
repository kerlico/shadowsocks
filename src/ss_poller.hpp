#pragma once

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <unistd.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define KERLICO_SS_USE_KQUEUE 1
#include <sys/event.h>
#elif defined(__linux__)
#define KERLICO_SS_USE_KQUEUE 0
#include <sys/epoll.h>
#else
#error "Unsupported platform for SsRelayPoller"
#endif

namespace kerlico::ss_detail {

enum PollMask : uint8_t {
    kEvNone = 0,
    kEvRead = 1u << 0,
    kEvWrite = 1u << 1,
    kEvErr = 1u << 2,
    kEvHup = 1u << 3,
};

struct PollReady {
    uintptr_t token{0};
    int64_t avail_bytes{-1};
    uint8_t revents{0};
};

// Tokens identify shard entries even if a descriptor number is reused.
class SsRelayPoller {
public:
    SsRelayPoller() noexcept = default;
    ~SsRelayPoller() noexcept { close(); }

    SsRelayPoller(const SsRelayPoller&) = delete;
    SsRelayPoller& operator=(const SsRelayPoller&) = delete;

    bool open() noexcept {
        if (fd_ >= 0) return true;
#if KERLICO_SS_USE_KQUEUE
        fd_ = ::kqueue();
        if (fd_ >= 0) (void)::fcntl(fd_, F_SETFD, FD_CLOEXEC);
#else
        fd_ = ::epoll_create1(EPOLL_CLOEXEC);
#endif
        return fd_ >= 0;
    }

    void close() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool update(int sock_fd, uint8_t& cur_mask, uint8_t new_mask, uintptr_t token) noexcept {
        if (fd_ < 0 || sock_fd < 0) return false;
        if (cur_mask == new_mask) return true;
#if KERLICO_SS_USE_KQUEUE
        const uint8_t diff = static_cast<uint8_t>(cur_mask ^ new_mask);
        struct kevent changes[2];
        int nchanges = 0;
        if (diff & kEvRead) {
            const uint16_t act = (new_mask & kEvRead) ? EV_ADD : EV_DELETE;
            EV_SET(&changes[nchanges++], sock_fd, EVFILT_READ, act, 0, 0,
                   reinterpret_cast<void*>(token));
        }
        if (diff & kEvWrite) {
            const uint16_t act = (new_mask & kEvWrite) ? EV_ADD : EV_DELETE;
            EV_SET(&changes[nchanges++], sock_fd, EVFILT_WRITE, act, 0, 0,
                   reinterpret_cast<void*>(token));
        }
        if (nchanges > 0 && ::kevent(fd_, changes, nchanges, nullptr, 0, nullptr) < 0) {
            if (errno != ENOENT) return false;
        }
#else
        epoll_event ev{};
        ev.data.u64 = static_cast<uint64_t>(token);
        if (new_mask & kEvRead) ev.events |= EPOLLIN | EPOLLRDHUP;
        if (new_mask & kEvWrite) ev.events |= EPOLLOUT;
        int op = EPOLL_CTL_MOD;
        if (cur_mask == 0 && new_mask != 0) op = EPOLL_CTL_ADD;
        else if (new_mask == 0) op = EPOLL_CTL_DEL;
        if (::epoll_ctl(fd_, op, sock_fd, op == EPOLL_CTL_DEL ? nullptr : &ev) < 0) {
            if (op == EPOLL_CTL_MOD && errno == ENOENT) {
                if (::epoll_ctl(fd_, EPOLL_CTL_ADD, sock_fd, &ev) < 0) return false;
            } else if (op != EPOLL_CTL_DEL || (errno != ENOENT && errno != EBADF)) {
                return false;
            }
        }
#endif
        cur_mask = new_mask;
        return true;
    }

    void remove(int sock_fd, uint8_t& cur_mask) noexcept {
        if (cur_mask != 0) {
            (void)update(sock_fd, cur_mask, 0, 0);
            cur_mask = 0;
        }
    }

    int wait(PollReady* out, int max_events, int timeout_ms) noexcept {
        if (fd_ < 0 || max_events <= 0) return -1;
#if KERLICO_SS_USE_KQUEUE
        constexpr int kCap = 128;
        struct kevent evs[kCap];
        const int ask = std::min(max_events, kCap);
        struct timespec ts{};
        const struct timespec* tsp = nullptr;
        if (timeout_ms >= 0) {
            ts.tv_sec = timeout_ms / 1000;
            ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1'000'000L;
            tsp = &ts;
        }
        int n = 0;
        do {
            n = ::kevent(fd_, nullptr, 0, evs, ask, tsp);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return n;
        for (int i = 0; i < n; ++i) {
            uint8_t mask = 0;
            int64_t avail = -1;
            if (evs[i].filter == EVFILT_READ) {
                mask |= kEvRead;
                avail = static_cast<int64_t>(evs[i].data);
            }
            if (evs[i].filter == EVFILT_WRITE) mask |= kEvWrite;
            if (evs[i].flags & EV_ERROR) mask |= kEvErr;
            out[i] = PollReady{reinterpret_cast<uintptr_t>(evs[i].udata), avail, mask};
        }
        return n;
#else
        constexpr int kCap = 128;
        epoll_event evs[kCap];
        const int ask = std::min(max_events, kCap);
        int n = 0;
        do {
            n = ::epoll_wait(fd_, evs, ask, timeout_ms);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return n;
        for (int i = 0; i < n; ++i) {
            uint8_t mask = 0;
            if (evs[i].events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) mask |= kEvRead;
            if (evs[i].events & EPOLLOUT) mask |= kEvWrite;
            if (evs[i].events & EPOLLERR) mask |= kEvErr;
            if (evs[i].events & EPOLLHUP) mask |= kEvHup;
            out[i] = PollReady{static_cast<uintptr_t>(evs[i].data.u64), -1, mask};
        }
        return n;
#endif
    }

private:
    int fd_{-1};
};

}  // namespace kerlico::ss_detail
