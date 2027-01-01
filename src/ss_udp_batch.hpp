#pragma once

#include "kerlico/core/fast_containers.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <sys/socket.h>
#include <sys/uio.h>
#include <vector>

namespace kerlico::ss_detail {

// One listener owns the storage. Linux message headers point into the
// address and payload arrays for the lifetime of this object.
class UdpReceiveBatch {
public:
#if defined(__linux__)
    UdpReceiveBatch() : addresses_(kBatch), buffers_(kBatch), messages_(kBatch) {
        for (int i = 0; i < kBatch; ++i) {
            buffers_[i].iov_base = slab_.data() + i * kStride;
            buffers_[i].iov_len = kMaxDatagram;
            auto& header = messages_[i].msg_hdr;
            header.msg_name = &addresses_[i];
            header.msg_namelen = sizeof(sockaddr_storage);
            header.msg_iov = &buffers_[i];
            header.msg_iovlen = 1;
        }
    }
#else
    UdpReceiveBatch() = default;
#endif
    UdpReceiveBatch(const UdpReceiveBatch&) = delete;
    UdpReceiveBatch& operator=(const UdpReceiveBatch&) = delete;

    // The visitor borrows the payload and peer only for the call. A full
    // batch permits another nonblocking receive before returning to poll.
    template <typename Visit>
    bool receive(int fd, Visit&& visit) {
#if defined(__linux__)
        int got = 0;
        do {
            got = ::recvmmsg(fd, messages_.data(), kBatch, MSG_DONTWAIT, nullptr);
        } while (got < 0 && errno == EINTR);
        for (int i = 0; i < got; ++i) {
            auto& message = messages_[i];
            const socklen_t length = message.msg_hdr.msg_namelen;
            message.msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            message.msg_hdr.msg_flags = 0;
            if (message.msg_len > 0) {
                visit(static_cast<const uint8_t*>(buffers_[i].iov_base), message.msg_len,
                      addresses_[i], length);
            }
        }
        return got == kBatch;
#else
        sockaddr_storage from{};
        for (int i = 0; i < kBatch; ++i) {
            socklen_t length = sizeof(from);
            ssize_t n = 0;
            do {
                n = ::recvfrom(fd, slab_.data(), kMaxDatagram, MSG_DONTWAIT,
                               reinterpret_cast<sockaddr*>(&from), &length);
            } while (n < 0 && errno == EINTR);
            if (n < 0) return false;
            if (n > 0) {
                visit(slab_.data(), static_cast<size_t>(n), from, length);
            }
        }
        return true;
#endif
    }

private:
    static constexpr int kBatch = 64;
    static constexpr size_t kStride = 65'536;
    static constexpr size_t kMaxDatagram = 65'535;
#if defined(__linux__)
    AlignedRawBuf slab_{kBatch * kStride};
    std::vector<sockaddr_storage> addresses_;
    std::vector<iovec> buffers_;
    std::vector<mmsghdr> messages_;
#else
    AlignedRawBuf slab_{kStride};
#endif
};

}  // namespace kerlico::ss_detail
