#pragma once

#include "kerlico/core/fast_containers.hpp"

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
        const int got = ::recvmmsg(fd, messages_.data(), kBatch, MSG_DONTWAIT, nullptr);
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
        for (int i = 0; i < kBatch; ++i) {
            sockaddr_storage from{};
            socklen_t length = sizeof(from);
            const ssize_t n = ::recvfrom(fd, slab_.data(), kMaxDatagram, MSG_DONTWAIT,
                                         reinterpret_cast<sockaddr*>(&from), &length);
            if (n <= 0) return false;
            visit(slab_.data(), static_cast<size_t>(n), from, length);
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
