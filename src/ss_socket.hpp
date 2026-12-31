#pragma once

#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>

namespace kerlico::ss_detail {

inline int io_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

inline int64_t steady_sec_now() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline uint64_t wall_sec_now() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

inline bool set_nonblocking_no_timeouts(int fd, bool is_tcp) noexcept {
    if (fd < 0) return false;
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    if (is_tcp) {
        set_tcp_socket_timeouts(fd, 0, 0);
    } else {
        struct timeval zero_tv{};
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
        (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &zero_tv, sizeof(zero_tv));
    }
    return true;
}

inline void set_socket_nosigpipe(int fd, bool tcp) noexcept {
    if (tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

inline void tune_udp_socket_buffers(int fd) noexcept {
    if (fd < 0) return;
    for (int sz : {4 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {4 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

inline void set_socket_timeouts(int fd, int timeout_ms) noexcept {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout_ms % 1000) * 1000);
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

inline std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

inline bool parse_ip_sockaddr(const std::string& raw_ip, uint16_t port, sockaddr_storage& ss,
                              socklen_t& ss_len, int& family) {
    std::string ip = strip_brackets(raw_ip);
    std::memset(&ss, 0, sizeof(ss));
    in_addr v4{};
    if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        ss_len = sizeof(sockaddr_in);
        family = AF_INET;
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        ss_len = sizeof(sockaddr_in6);
        family = AF_INET6;
        return true;
    }
    return false;
}

inline bool write_all(int fd, const uint8_t* data, size_t length) noexcept {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, io_send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

}  // namespace kerlico::ss_detail
