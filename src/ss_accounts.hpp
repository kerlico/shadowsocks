#pragma once

#include "inbound.hpp"
#include "kerlico/core/fast_containers.hpp"

#include <openssl/mem.h>

#include <cstring>

namespace kerlico {

// TCP workers retain a snapshot for the handshake. The UDP receiver can reuse
// its snapshot until snapshot_epoch_ changes. Publish only fully built indexes.
struct Ss2022Inbound::AccountSnapshot {
    struct Hash16Hasher {
        size_t operator()(const std::array<uint8_t, 16>& h) const noexcept {
            uint64_t w0 = 0;
            uint64_t w1 = 0;
            std::memcpy(&w0, h.data(), 8);
            std::memcpy(&w1, h.data() + 8, 8);
            return static_cast<size_t>((w0 ^ (w1 * 0x9E3779B97F4A7C15ULL)));
        }
    };

    struct Hash16Equal {
        bool operator()(const std::array<uint8_t, 16>& a,
                        const std::array<uint8_t, 16>& b) const noexcept {
            return CRYPTO_memcmp(a.data(), b.data(), 16) == 0;
        }
    };

    struct Entry {
        std::vector<uint8_t> key;
        std::string email;
        std::array<uint8_t, 16> hash{};
        std::shared_ptr<const ss2022::XChaChaCipher> xchacha;
    };

    std::vector<uint8_t> server_key;
    std::array<uint8_t, 16> server_key_hash{};
    std::shared_ptr<const ss2022::XChaChaCipher> server_xchacha;
    std::vector<Entry> entries;
    FlatHashMap<std::array<uint8_t, 16>, size_t, Hash16Hasher, Hash16Equal> index_by_hash;
};

}  // namespace kerlico
