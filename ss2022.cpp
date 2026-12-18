#include "ss2022.hpp"

#include <blake3.h>
#include <openssl/aead.h>

#include <cstring>

namespace kerlico::ss2022 {

std::optional<Method> parse_method(const std::string& name) {
    if (name == "2022-blake3-aes-128-gcm") return Method{name.c_str(), 16, 16};
    if (name == "2022-blake3-aes-256-gcm") return Method{name.c_str(), 32, 32};
    return std::nullopt;
}

// Official derivation (shadowsocks-crypto 0.8.0, src/v2/tcp/mod.rs):
//   key_material = [key, salt].concat()
//   blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey")
void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key_raw(&hasher, "shadowsocks 2022 session subkey",
                                      strlen("shadowsocks 2022 session subkey"));
    blake3_hasher_update(&hasher, key, key_size);
    blake3_hasher_update(&hasher, salt, salt_size);
    blake3_hasher_finalize(&hasher, out, key_size);
}

struct AeadCipher::Impl {
    EVP_AEAD_CTX ctx{};
    bool ok{false};
    ~Impl() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }
};

AeadCipher::AeadCipher(const uint8_t* key, size_t key_size)
    : impl_(std::make_unique<Impl>()) {
    const EVP_AEAD* aead = key_size == 16 ? EVP_aead_aes_128_gcm() : EVP_aead_aes_256_gcm();
    impl_->ok = EVP_AEAD_CTX_init(&impl_->ctx, aead, key, key_size, 16, nullptr);
}

AeadCipher::~AeadCipher() = default;

// 2022 nonce: 4 zero bytes + big-endian 64-bit counter.
static void nonce_of(uint64_t counter, uint8_t* out) {
    std::memset(out, 0, 4);
    for (int i = 0; i < 8; ++i) out[4 + i] = uint8_t(counter >> (56 - i * 8));
}

bool AeadCipher::seal(uint64_t counter, const uint8_t* plaintext, size_t length,
                      const uint8_t* additional, size_t additional_length,
                      std::vector<uint8_t>& out) {
    if (!impl_->ok) return false;
    uint8_t nonce[12];
    nonce_of(counter, nonce);
    out.resize(length + 16);
    size_t out_length = 0;
    if (!EVP_AEAD_CTX_seal(&impl_->ctx, out.data(), &out_length, out.size(), nonce,
                           sizeof nonce, plaintext, length, additional,
                           additional_length)) {
        out.clear();
        return false;
    }
    out.resize(out_length);
    return true;
}

bool AeadCipher::open(uint64_t counter, const uint8_t* ciphertext, size_t length,
                      const uint8_t* additional, size_t additional_length,
                      std::vector<uint8_t>& out) {
    if (!impl_->ok || length < 16) return false;
    uint8_t nonce[12];
    nonce_of(counter, nonce);
    out.resize(length - 16);
    size_t out_length = 0;
    if (!EVP_AEAD_CTX_open(&impl_->ctx, out.data(), &out_length, out.size(), nonce,
                           sizeof nonce, ciphertext, length, additional,
                           additional_length)) {
        out.clear();
        return false;
    }
    out.resize(out_length);
    return true;
}

std::optional<HeaderStart> parse_header_start(const std::vector<uint8_t>& chunk) {
    if (chunk.size() < 1 + 8 + 2) return std::nullopt;
    HeaderStart header;
    header.type = chunk[0];
    // Client requests carry type 0 (StreamType::Client seen from the server).
    if (header.type != 0) return std::nullopt;
    uint64_t stamp = 0;
    for (int i = 0; i < 8; ++i) stamp = (stamp << 8) | chunk[1 + i];
    header.timestamp = stamp;
    header.length = (uint16_t(chunk[9]) << 8) | chunk[10];
    return header;
}

std::optional<Request> parse_request(const std::vector<uint8_t>& chunk) {
    // SOCKS5_ADDR_TYPE_* address followed by padding_size and data.
    if (chunk.size() < 1 + 1 + 2) return std::nullopt;  // atype + minimal addr tail
    size_t at = 0;
    Request request;

    switch (chunk[at]) {
        case 0x01: {  // IPv4: 4 bytes + port
            if (chunk.size() < at + 1 + 4 + 2) return std::nullopt;
            char text[16];
            std::snprintf(text, sizeof text, "%u.%u.%u.%u", chunk[at + 1], chunk[at + 2],
                          chunk[at + 3], chunk[at + 4]);
            request.host = text;
            at += 5;
            break;
        }
        case 0x03: {  // domain: length byte + name + port
            uint8_t name_length = chunk[at + 1];
            if (chunk.size() < at + 2 + name_length + 2) return std::nullopt;
            request.host.assign(reinterpret_cast<const char*>(chunk.data()) + at + 2,
                                name_length);
            at += 2 + name_length;
            break;
        }
        case 0x04: {  // IPv6: 16 bytes + port
            if (chunk.size() < at + 1 + 16 + 2) return std::nullopt;
            char text[46];
            std::snprintf(text, sizeof text,
                          "%x:%x:%x:%x:%x:%x:%x:%x",
                          (chunk[at + 1] << 8) | chunk[at + 2],
                          (chunk[at + 3] << 8) | chunk[at + 4],
                          (chunk[at + 5] << 8) | chunk[at + 6],
                          (chunk[at + 7] << 8) | chunk[at + 8],
                          (chunk[at + 9] << 8) | chunk[at + 10],
                          (chunk[at + 11] << 8) | chunk[at + 12],
                          (chunk[at + 13] << 8) | chunk[at + 14],
                          (chunk[at + 15] << 8) | chunk[at + 16]);
            request.host = text;
            at += 17;
            break;
        }
        default:
            return std::nullopt;
    }

    if (chunk.size() < at + 2) return std::nullopt;
    request.port = (uint16_t(chunk[at]) << 8) | chunk[at + 1];
    at += 2;
    if (request.port == 0) return std::nullopt;

    // padding_size | padding
    if (chunk.size() < at + 2) return std::nullopt;
    uint16_t padding_size = (uint16_t(chunk[at]) << 8) | chunk[at + 1];
    at += 2;
    if (padding_size > MAX_PADDING_SIZE) return std::nullopt;
    if (chunk.size() < at + padding_size) return std::nullopt;
    at += padding_size;

    request.initial_data.assign(chunk.begin() + static_cast<long>(at), chunk.end());
    return request;
}

}  // namespace kerlico::ss2022
