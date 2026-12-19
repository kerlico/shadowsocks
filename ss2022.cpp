#include "ss2022.hpp"

#include <blake3.h>
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/base64.h>

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <sys/random.h>

namespace kerlico::ss2022 {

namespace {

constexpr const char* kSessionSubkeyContext = "shadowsocks 2022 session subkey";
constexpr const char* kIdentitySubkeyContext = "shadowsocks 2022 identity subkey";

void put_u16_be(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v >> 8));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void put_u64_be(std::vector<uint8_t>& buf, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>(v >> (56 - i * 8)));
    }
}

void write_u64_be(uint8_t* dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>(v >> (56 - i * 8));
    }
}

uint16_t read_u16_be(const uint8_t* src) {
    return static_cast<uint16_t>((uint16_t(src[0]) << 8) | src[1]);
}

uint64_t read_u64_be(const uint8_t* src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | src[i];
    return v;
}

uint16_t choose_padding_len(size_t payload_len) {
    if (payload_len > 0) return 0;
    uint8_t rnd = 16;
    if (::getentropy(&rnd, 1) != 0) rnd = 16;
    return static_cast<uint16_t>(16 + (rnd % 49));
}

bool parse_hex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.empty() || hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

bool xchacha20_poly1305_seal(const uint8_t* key, size_t key_size, const uint8_t nonce[24],
                             const uint8_t* plain, size_t plain_len, std::vector<uint8_t>& out) {
    if (key_size != 32) return false;
    EVP_AEAD_CTX ctx{};
    if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_xchacha20_poly1305(), key, key_size, 16, nullptr)) {
        return false;
    }
    out.resize(plain_len + 16);
    size_t out_len = 0;
    bool ok = EVP_AEAD_CTX_seal(&ctx, out.data(), &out_len, out.size(), nonce, 24, plain,
                                plain_len, nullptr, 0) == 1;
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok) {
        out.clear();
        return false;
    }
    out.resize(out_len);
    return true;
}

bool xchacha20_poly1305_open(const uint8_t* key, size_t key_size, const uint8_t nonce[24],
                             const uint8_t* cipher, size_t cipher_len,
                             std::vector<uint8_t>& out) {
    if (key_size != 32 || cipher_len < 16) return false;
    EVP_AEAD_CTX ctx{};
    if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_xchacha20_poly1305(), key, key_size, 16, nullptr)) {
        return false;
    }
    out.resize(cipher_len - 16);
    size_t out_len = 0;
    bool ok = EVP_AEAD_CTX_open(&ctx, out.data(), &out_len, out.size(), nonce, 24, cipher,
                                cipher_len, nullptr, 0) == 1;
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok) {
        out.clear();
        return false;
    }
    out.resize(out_len);
    return true;
}

std::optional<UdpClientPacket> parse_udp_client_body(uint64_t client_session_id,
                                                     uint64_t packet_id,
                                                     const uint8_t* body, size_t body_len) {
    // [type(1 == 0), timestamp(8 BE), padding_size(2 BE), padding, SOCKS_ADDR, payload]
    if (body_len < 1 + 8 + 2 + 4) return std::nullopt;
    if (body[0] != 0) return std::nullopt;
    uint64_t timestamp = read_u64_be(body + 1);
    uint16_t padding_len = read_u16_be(body + 9);
    size_t at = 11;
    if (body_len < at + padding_len) return std::nullopt;
    at += padding_len;

    std::string host;
    uint16_t port = 0;
    if (!decode_socks_address(body, body_len, at, host, port) || port == 0) {
        return std::nullopt;
    }

    UdpClientPacket pkt;
    pkt.client_session_id = client_session_id;
    pkt.packet_id = packet_id;
    pkt.timestamp = timestamp;
    pkt.host = std::move(host);
    pkt.port = port;
    pkt.payload.assign(body + at, body + body_len);
    return pkt;
}

std::optional<UdpServerPacket> parse_udp_server_body(uint64_t server_session_id,
                                                     uint64_t packet_id,
                                                     const uint8_t* body, size_t body_len) {
    // [type(1 == 1), timestamp(8 BE), client_session_id(8 BE), padding_size(2 BE), padding, SOCKS_ADDR, payload]
    if (body_len < 1 + 8 + 8 + 2 + 4) return std::nullopt;
    if (body[0] != 1) return std::nullopt;
    uint64_t timestamp = read_u64_be(body + 1);
    uint64_t client_session_id = read_u64_be(body + 9);
    uint16_t padding_len = read_u16_be(body + 17);
    size_t at = 19;
    if (body_len < at + padding_len) return std::nullopt;
    at += padding_len;

    std::string host;
    uint16_t port = 0;
    if (!decode_socks_address(body, body_len, at, host, port)) {
        return std::nullopt;
    }

    UdpServerPacket pkt;
    pkt.server_session_id = server_session_id;
    pkt.packet_id = packet_id;
    pkt.timestamp = timestamp;
    pkt.client_session_id = client_session_id;
    pkt.host = std::move(host);
    pkt.port = port;
    pkt.payload.assign(body + at, body + body_len);
    return pkt;
}

}  // namespace

std::optional<Method> parse_method(const std::string& name) {
    if (name == "2022-blake3-aes-128-gcm") {
        return Method{"2022-blake3-aes-128-gcm", 16, 16, CipherKind::Aes128Gcm, true};
    }
    if (name == "2022-blake3-aes-256-gcm") {
        return Method{"2022-blake3-aes-256-gcm", 32, 32, CipherKind::Aes256Gcm, true};
    }
    if (name == "2022-blake3-chacha20-poly1305") {
        return Method{"2022-blake3-chacha20-poly1305", 32, 32, CipherKind::ChaCha20Poly1305,
                      false};
    }
    return std::nullopt;
}

void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key_raw(&hasher, kSessionSubkeyContext,
                                      std::strlen(kSessionSubkeyContext));
    blake3_hasher_update(&hasher, key, key_size);
    blake3_hasher_update(&hasher, salt, salt_size);
    blake3_hasher_finalize(&hasher, out, key_size);
}

void derive_identity_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                            size_t salt_size, uint8_t* out) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key_raw(&hasher, kIdentitySubkeyContext,
                                      std::strlen(kIdentitySubkeyContext));
    blake3_hasher_update(&hasher, key, key_size);
    blake3_hasher_update(&hasher, salt, salt_size);
    blake3_hasher_finalize(&hasher, out, key_size);
}

void identity_hash16(const uint8_t* key, size_t key_size, uint8_t out[16]) {
    uint8_t digest[BLAKE3_OUT_LEN];
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, key, key_size);
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));
    std::memcpy(out, digest, 16);
}

bool aes_ecb_encrypt_block(const uint8_t* key, size_t key_size, const uint8_t in[16],
                           uint8_t out[16]) {
    if (key_size != 16 && key_size != 32) return false;
    AES_KEY aes{};
    if (AES_set_encrypt_key(key, static_cast<unsigned>(key_size * 8), &aes) != 0) return false;
    AES_encrypt(in, out, &aes);
    return true;
}

bool aes_ecb_decrypt_block(const uint8_t* key, size_t key_size, const uint8_t in[16],
                           uint8_t out[16]) {
    if (key_size != 16 && key_size != 32) return false;
    AES_KEY aes{};
    if (AES_set_decrypt_key(key, static_cast<unsigned>(key_size * 8), &aes) != 0) return false;
    AES_decrypt(in, out, &aes);
    return true;
}

bool parse_key_material(const std::string& text, size_t expected_len, std::vector<uint8_t>& out) {
    if (expected_len == 0 || text.empty()) return false;
    if (parse_hex(text, out) && out.size() == expected_len) {
        return true;
    }

    std::string padded = text;
    while (padded.size() % 4 != 0) padded.push_back('=');

    size_t max_len = 0;
    if (EVP_DecodedLength(&max_len, padded.size()) == 1 && max_len >= expected_len) {
        std::vector<uint8_t> decoded(max_len);
        size_t actual_len = 0;
        if (EVP_DecodeBase64(decoded.data(), &actual_len, decoded.size(),
                             reinterpret_cast<const uint8_t*>(padded.data()),
                             padded.size()) == 1 &&
            actual_len == expected_len) {
            decoded.resize(actual_len);
            out = std::move(decoded);
            return true;
        }
    }
    out.clear();
    return false;
}

bool parse_password_keys(const Method& method, const std::string& password,
                         std::vector<uint8_t>& user_key,
                         std::vector<std::vector<uint8_t>>& identity_keys) {
    user_key.clear();
    identity_keys.clear();
    if (method.key_size == 0 || password.empty()) return false;

    if (!method.supports_eih || password.find(':') == std::string::npos) {
        return parse_key_material(password, method.key_size, user_key);
    }

    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= password.size()) {
        size_t colon = password.find(':', start);
        if (colon == std::string::npos) {
            parts.push_back(password.substr(start));
            break;
        }
        parts.push_back(password.substr(start, colon - start));
        start = colon + 1;
    }
    if (parts.empty()) return false;

    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        std::vector<uint8_t> ipsk;
        if (!parse_key_material(parts[i], method.key_size, ipsk)) return false;
        identity_keys.push_back(std::move(ipsk));
    }
    return parse_key_material(parts.back(), method.key_size, user_key);
}

bool encode_socks_address(const std::string& raw_host, uint16_t port, std::vector<uint8_t>& out) {
    std::string host = strip_brackets(raw_host);
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        out.push_back(0x01);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&v4);
        out.insert(out.end(), bytes, bytes + 4);
    } else {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
            out.push_back(0x04);
            const auto* bytes = reinterpret_cast<const uint8_t*>(&v6);
            out.insert(out.end(), bytes, bytes + 16);
        } else {
            if (host.empty() || host.size() > 255) return false;
            out.push_back(0x03);
            out.push_back(static_cast<uint8_t>(host.size()));
            out.insert(out.end(), host.begin(), host.end());
        }
    }
    put_u16_be(out, port);
    return true;
}

bool decode_socks_address(const uint8_t* data, size_t length, size_t& at,
                          std::string& host, uint16_t& port) {
    if (at >= length) return false;
    uint8_t atyp = data[at];
    switch (atyp) {
        case 0x01: {
            if (length < at + 1 + 4 + 2) return false;
            char text[16];
            std::snprintf(text, sizeof(text), "%u.%u.%u.%u", data[at + 1], data[at + 2],
                          data[at + 3], data[at + 4]);
            host = text;
            at += 5;
            break;
        }
        case 0x03: {
            if (length < at + 2) return false;
            uint8_t name_length = data[at + 1];
            if (name_length == 0 || length < at + 2 + name_length + 2) return false;
            host.assign(reinterpret_cast<const char*>(data) + at + 2, name_length);
            at += 2 + name_length;
            break;
        }
        case 0x04: {
            if (length < at + 1 + 16 + 2) return false;
            char text[46];
            std::snprintf(text, sizeof(text), "%x:%x:%x:%x:%x:%x:%x:%x",
                          (data[at + 1] << 8) | data[at + 2],
                          (data[at + 3] << 8) | data[at + 4],
                          (data[at + 5] << 8) | data[at + 6],
                          (data[at + 7] << 8) | data[at + 8],
                          (data[at + 9] << 8) | data[at + 10],
                          (data[at + 11] << 8) | data[at + 12],
                          (data[at + 13] << 8) | data[at + 14],
                          (data[at + 15] << 8) | data[at + 16]);
            host = text;
            at += 17;
            break;
        }
        default:
            return false;
    }
    if (length < at + 2) return false;
    port = read_u16_be(data + at);
    at += 2;
    return true;
}

struct AeadCipher::Impl {
    EVP_AEAD_CTX ctx{};
    bool ok{false};
    ~Impl() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }
};

AeadCipher::AeadCipher(const uint8_t* key, size_t key_size)
    : AeadCipher(key_size == 16 ? CipherKind::Aes128Gcm : CipherKind::Aes256Gcm, key, key_size) {}

AeadCipher::AeadCipher(CipherKind kind, const uint8_t* key, size_t key_size)
    : impl_(std::make_unique<Impl>()) {
    const EVP_AEAD* aead = nullptr;
    switch (kind) {
        case CipherKind::Aes128Gcm:
            if (key_size == 16) aead = EVP_aead_aes_128_gcm();
            break;
        case CipherKind::Aes256Gcm:
            if (key_size == 32) aead = EVP_aead_aes_256_gcm();
            break;
        case CipherKind::ChaCha20Poly1305:
            if (key_size == 32) aead = EVP_aead_chacha20_poly1305();
            break;
    }
    if (aead != nullptr) {
        impl_->ok = EVP_AEAD_CTX_init(&impl_->ctx, aead, key, key_size, 16, nullptr) == 1;
    }
}

AeadCipher::~AeadCipher() = default;

// Official SIP022 TCP nonce (shadowsocks-crypto v2/tcp/mod.rs `increase_nonce`):
// 12-byte little-endian counter starting at 0.
static void nonce_of(uint64_t counter, uint8_t* out) {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(counter >> (i * 8));
    std::memset(out + 8, 0, 4);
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
                           sizeof(nonce), plaintext, length, additional,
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
                           sizeof(nonce), ciphertext, length, additional,
                           additional_length)) {
        out.clear();
        return false;
    }
    out.resize(out_length);
    return true;
}

bool AeadCipher::seal_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                            size_t length, std::vector<uint8_t>& out) {
    if (!impl_->ok) return false;
    out.resize(length + 16);
    size_t out_length = 0;
    if (!EVP_AEAD_CTX_seal(&impl_->ctx, out.data(), &out_length, out.size(), nonce, nonce_len,
                           plaintext, length, nullptr, 0)) {
        out.clear();
        return false;
    }
    out.resize(out_length);
    return true;
}

bool AeadCipher::open_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                            size_t length, std::vector<uint8_t>& out) {
    if (!impl_->ok || length < 16) return false;
    out.resize(length - 16);
    size_t out_length = 0;
    if (!EVP_AEAD_CTX_open(&impl_->ctx, out.data(), &out_length, out.size(), nonce, nonce_len,
                           ciphertext, length, nullptr, 0)) {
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
    if (header.type != 0) return std::nullopt;
    header.timestamp = read_u64_be(chunk.data() + 1);
    header.length = read_u16_be(chunk.data() + 9);
    return header;
}

std::optional<Request> parse_request(const std::vector<uint8_t>& chunk) {
    if (chunk.size() < 1 + 1 + 2) return std::nullopt;
    size_t at = 0;
    Request request;
    if (!decode_socks_address(chunk.data(), chunk.size(), at, request.host, request.port)) {
        return std::nullopt;
    }
    if (request.port == 0) return std::nullopt;

    if (chunk.size() < at + 2) return std::nullopt;
    uint16_t padding_size = read_u16_be(chunk.data() + at);
    at += 2;
    if (padding_size > MAX_PADDING_SIZE) return std::nullopt;
    if (chunk.size() < at + padding_size) return std::nullopt;
    at += padding_size;

    request.initial_data.assign(chunk.begin() + static_cast<long>(at), chunk.end());
    return request;
}

// ------------------------ SIP022 UDP Wire Format ----------------------------

bool seal_udp_client_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            const std::vector<std::vector<uint8_t>>& identity_keys,
                            uint64_t client_session_id, uint64_t packet_id, uint64_t timestamp,
                            const std::string& host, uint16_t port, const uint8_t* payload,
                            size_t payload_len, std::vector<uint8_t>& out) {
    if (user_key.size() != method.key_size || port == 0) return false;
    out.clear();

    uint16_t padding_len = choose_padding_len(payload_len);

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        uint8_t nonce[24];
        if (::getentropy(nonce, sizeof(nonce)) != 0) return false;

        std::vector<uint8_t> plain;
        plain.reserve(8 + 8 + 1 + 8 + 2 + padding_len + 32 + payload_len);
        put_u64_be(plain, client_session_id);
        put_u64_be(plain, packet_id);
        plain.push_back(0);  // CLIENT_SOCKET_TYPE
        put_u64_be(plain, timestamp);
        put_u16_be(plain, padding_len);
        if (padding_len > 0) plain.insert(plain.end(), padding_len, 0);
        if (!encode_socks_address(host, port, plain)) return false;
        if (payload_len > 0 && payload != nullptr) {
            plain.insert(plain.end(), payload, payload + payload_len);
        }

        std::vector<uint8_t> sealed;
        if (!xchacha20_poly1305_seal(user_key.data(), user_key.size(), nonce, plain.data(),
                                     plain.size(), sealed)) {
            return false;
        }
        out.reserve(sizeof(nonce) + sealed.size());
        out.insert(out.end(), nonce, nonce + sizeof(nonce));
        out.insert(out.end(), sealed.begin(), sealed.end());
        return true;
    }

    // AES-128-GCM / AES-256-GCM: 16-byte separate header + optional EIH + AES-GCM body.
    uint8_t header[16];
    write_u64_be(header, client_session_id);
    write_u64_be(header + 8, packet_id);

    std::vector<uint8_t> eih_bytes;
    if (method.supports_eih && !identity_keys.empty()) {
        eih_bytes.reserve(identity_keys.size() * 16);
        for (size_t i = 0; i < identity_keys.size(); ++i) {
            if (identity_keys[i].size() != method.key_size) return false;
            const auto& ipsk = identity_keys[i];
            const auto& ipskn = (i + 1 < identity_keys.size()) ? identity_keys[i + 1] : user_key;
            uint8_t xored[16];
            identity_hash16(ipskn.data(), ipskn.size(), xored);
            for (int j = 0; j < 16; ++j) xored[j] ^= header[j];
            uint8_t eih_block[16];
            if (!aes_ecb_encrypt_block(ipsk.data(), ipsk.size(), xored, eih_block)) return false;
            eih_bytes.insert(eih_bytes.end(), eih_block, eih_block + 16);
        }
    }

    std::vector<uint8_t> body;
    body.reserve(1 + 8 + 2 + padding_len + 32 + payload_len);
    body.push_back(0);  // CLIENT_SOCKET_TYPE
    put_u64_be(body, timestamp);
    put_u16_be(body, padding_len);
    if (padding_len > 0) body.insert(body.end(), padding_len, 0);
    if (!encode_socks_address(host, port, body)) return false;
    if (payload_len > 0 && payload != nullptr) {
        body.insert(body.end(), payload, payload + payload_len);
    }

    std::vector<uint8_t> subkey(method.key_size);
    derive_subkey(user_key.data(), user_key.size(), header /* session_id BE */, 8, subkey.data());
    AeadCipher aead(method.kind, subkey.data(), subkey.size());
    std::vector<uint8_t> sealed_body;
    if (!aead.seal_nonce(header + 4 /* header[4..16] */, 12, body.data(), body.size(),
                         sealed_body)) {
        return false;
    }

    const auto& outer_psk = identity_keys.empty() ? user_key : identity_keys[0];
    uint8_t enc_header[16];
    if (!aes_ecb_encrypt_block(outer_psk.data(), outer_psk.size(), header, enc_header)) {
        return false;
    }

    out.reserve(16 + eih_bytes.size() + sealed_body.size());
    out.insert(out.end(), enc_header, enc_header + 16);
    out.insert(out.end(), eih_bytes.begin(), eih_bytes.end());
    out.insert(out.end(), sealed_body.begin(), sealed_body.end());
    return true;
}

std::optional<UdpClientPacket> open_udp_client_packet_direct(
    const Method& method, const std::vector<uint8_t>& key, const uint8_t* data, size_t length) {
    if (key.size() != method.key_size) return std::nullopt;

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        if (length < 24 + 16 + 1 + 8 + 2 + 4 + 16) return std::nullopt;
        std::vector<uint8_t> plain;
        if (!xchacha20_poly1305_open(key.data(), key.size(), data, data + 24, length - 24,
                                     plain)) {
            return std::nullopt;
        }
        if (plain.size() < 16) return std::nullopt;
        uint64_t session_id = read_u64_be(plain.data());
        uint64_t packet_id = read_u64_be(plain.data() + 8);
        return parse_udp_client_body(session_id, packet_id, plain.data() + 16, plain.size() - 16);
    }

    if (length < 16 + 1 + 8 + 2 + 4 + 16) return std::nullopt;
    uint8_t header[16];
    if (!aes_ecb_decrypt_block(key.data(), key.size(), data, header)) return std::nullopt;
    uint64_t session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);

    std::vector<uint8_t> subkey(method.key_size);
    derive_subkey(key.data(), key.size(), header, 8, subkey.data());
    AeadCipher aead(method.kind, subkey.data(), subkey.size());
    std::vector<uint8_t> body;
    if (!aead.open_nonce(header + 4, 12, data + 16, length - 16, body)) {
        return std::nullopt;
    }
    return parse_udp_client_body(session_id, packet_id, body.data(), body.size());
}

std::optional<std::pair<std::array<uint8_t, 16>, UdpClientPacket>> open_udp_client_packet_eih(
    const Method& method, const std::vector<uint8_t>& server_key,
    const std::function<std::optional<std::vector<uint8_t>>(const std::array<uint8_t, 16>&)>&
        lookup_user_key,
    const uint8_t* data, size_t length) {
    if (!method.supports_eih || server_key.size() != method.key_size) return std::nullopt;
    if (length < 16 + 16 + 1 + 8 + 2 + 4 + 16) return std::nullopt;

    uint8_t header[16];
    if (!aes_ecb_decrypt_block(server_key.data(), server_key.size(), data, header)) {
        return std::nullopt;
    }
    uint8_t eih_dec[16];
    if (!aes_ecb_decrypt_block(server_key.data(), server_key.size(), data + 16, eih_dec)) {
        return std::nullopt;
    }
    std::array<uint8_t, 16> user_hash{};
    for (int i = 0; i < 16; ++i) user_hash[i] = eih_dec[i] ^ header[i];

    auto user_key = lookup_user_key(user_hash);
    if (!user_key.has_value() || user_key->size() != method.key_size) return std::nullopt;

    uint64_t session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);
    std::vector<uint8_t> subkey(method.key_size);
    derive_subkey(user_key->data(), user_key->size(), header, 8, subkey.data());
    AeadCipher aead(method.kind, subkey.data(), subkey.size());
    std::vector<uint8_t> body;
    if (!aead.open_nonce(header + 4, 12, data + 32, length - 32, body)) {
        return std::nullopt;
    }
    auto parsed = parse_udp_client_body(session_id, packet_id, body.data(), body.size());
    if (!parsed.has_value()) return std::nullopt;
    return std::make_pair(user_hash, std::move(*parsed));
}

bool seal_udp_server_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            uint64_t server_session_id, uint64_t packet_id, uint64_t timestamp,
                            uint64_t client_session_id, const std::string& host, uint16_t port,
                            const uint8_t* payload, size_t payload_len, std::vector<uint8_t>& out) {
    if (user_key.size() != method.key_size) return false;
    out.clear();

    uint16_t padding_len = choose_padding_len(payload_len);

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        uint8_t nonce[24];
        if (::getentropy(nonce, sizeof(nonce)) != 0) return false;

        std::vector<uint8_t> plain;
        plain.reserve(8 + 8 + 1 + 8 + 8 + 2 + padding_len + 32 + payload_len);
        put_u64_be(plain, server_session_id);
        put_u64_be(plain, packet_id);
        plain.push_back(1);  // SERVER_SOCKET_TYPE
        put_u64_be(plain, timestamp);
        put_u64_be(plain, client_session_id);
        put_u16_be(plain, padding_len);
        if (padding_len > 0) plain.insert(plain.end(), padding_len, 0);
        if (!encode_socks_address(host, port, plain)) return false;
        if (payload_len > 0 && payload != nullptr) {
            plain.insert(plain.end(), payload, payload + payload_len);
        }

        std::vector<uint8_t> sealed;
        if (!xchacha20_poly1305_seal(user_key.data(), user_key.size(), nonce, plain.data(),
                                     plain.size(), sealed)) {
            return false;
        }
        out.reserve(sizeof(nonce) + sealed.size());
        out.insert(out.end(), nonce, nonce + sizeof(nonce));
        out.insert(out.end(), sealed.begin(), sealed.end());
        return true;
    }

    uint8_t header[16];
    write_u64_be(header, server_session_id);
    write_u64_be(header + 8, packet_id);

    std::vector<uint8_t> body;
    body.reserve(1 + 8 + 8 + 2 + padding_len + 32 + payload_len);
    body.push_back(1);  // SERVER_SOCKET_TYPE
    put_u64_be(body, timestamp);
    put_u64_be(body, client_session_id);
    put_u16_be(body, padding_len);
    if (padding_len > 0) body.insert(body.end(), padding_len, 0);
    if (!encode_socks_address(host, port, body)) return false;
    if (payload_len > 0 && payload != nullptr) {
        body.insert(body.end(), payload, payload + payload_len);
    }

    std::vector<uint8_t> subkey(method.key_size);
    derive_subkey(user_key.data(), user_key.size(), header, 8, subkey.data());
    AeadCipher aead(method.kind, subkey.data(), subkey.size());
    std::vector<uint8_t> sealed_body;
    if (!aead.seal_nonce(header + 4, 12, body.data(), body.size(), sealed_body)) {
        return false;
    }

    uint8_t enc_header[16];
    if (!aes_ecb_encrypt_block(user_key.data(), user_key.size(), header, enc_header)) {
        return false;
    }

    out.reserve(16 + sealed_body.size());
    out.insert(out.end(), enc_header, enc_header + 16);
    out.insert(out.end(), sealed_body.begin(), sealed_body.end());
    return true;
}

std::optional<UdpServerPacket> open_udp_server_packet(const Method& method,
                                                      const std::vector<uint8_t>& user_key,
                                                      const uint8_t* data, size_t length) {
    if (user_key.size() != method.key_size) return std::nullopt;

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        if (length < 24 + 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
        std::vector<uint8_t> plain;
        if (!xchacha20_poly1305_open(user_key.data(), user_key.size(), data, data + 24,
                                     length - 24, plain)) {
            return std::nullopt;
        }
        if (plain.size() < 16) return std::nullopt;
        uint64_t server_session_id = read_u64_be(plain.data());
        uint64_t packet_id = read_u64_be(plain.data() + 8);
        return parse_udp_server_body(server_session_id, packet_id, plain.data() + 16,
                                     plain.size() - 16);
    }

    if (length < 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
    uint8_t header[16];
    if (!aes_ecb_decrypt_block(user_key.data(), user_key.size(), data, header)) return std::nullopt;
    uint64_t server_session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);

    std::vector<uint8_t> subkey(method.key_size);
    derive_subkey(user_key.data(), user_key.size(), header, 8, subkey.data());
    AeadCipher aead(method.kind, subkey.data(), subkey.size());
    std::vector<uint8_t> body;
    if (!aead.open_nonce(header + 4, 12, data + 16, length - 16, body)) {
        return std::nullopt;
    }
    return parse_udp_server_body(server_session_id, packet_id, body.data(), body.size());
}

}  // namespace kerlico::ss2022
