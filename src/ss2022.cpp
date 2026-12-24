#include "ss2022.hpp"

#include <blake3.h>
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/base64.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/md5.h>
#include <openssl/mem.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <new>
#include <sys/random.h>

namespace kerlico::ss2022 {

namespace {

constexpr const char* kSessionSubkeyContext = "shadowsocks 2022 session subkey";
constexpr const char* kIdentitySubkeyContext = "shadowsocks 2022 identity subkey";

void write_u16_be(uint8_t* dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>(v >> 8);
    dst[1] = static_cast<uint8_t>(v & 0xFF);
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

std::string_view strip_brackets_sv(std::string_view host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

const blake3_hasher& session_subkey_template() {
    static const blake3_hasher kTemplate = [] {
        blake3_hasher h{};
        blake3_hasher_init_derive_key_raw(&h, kSessionSubkeyContext,
                                          std::strlen(kSessionSubkeyContext));
        return h;
    }();
    return kTemplate;
}

const blake3_hasher& identity_subkey_template() {
    static const blake3_hasher kTemplate = [] {
        blake3_hasher h{};
        blake3_hasher_init_derive_key_raw(&h, kIdentitySubkeyContext,
                                          std::strlen(kIdentitySubkeyContext));
        return h;
    }();
    return kTemplate;
}

void derive_from_template(const blake3_hasher& tmpl, const uint8_t* key, size_t key_size,
                          const uint8_t* salt, size_t salt_size, uint8_t* out) {
    blake3_hasher hasher;
    std::memcpy(hasher.key, tmpl.key, sizeof(hasher.key));
    hasher.chunk = tmpl.chunk;
    hasher.cv_stack_len = 0;
    blake3_hasher_update(&hasher, key, key_size);
    blake3_hasher_update(&hasher, salt, salt_size);
    blake3_hasher_finalize(&hasher, out, key_size);
}

struct AeadCtxHolder {
    EVP_AEAD_CTX ctx{};
    bool ok{false};

    ~AeadCtxHolder() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }
};

// Official SIP022 TCP nonce (shadowsocks-crypto v2/tcp/mod.rs `increase_nonce`):
// 12-byte little-endian counter starting at 0.
inline void nonce_of(uint64_t counter, uint8_t out[12]) {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(counter >> (i * 8));
    std::memset(out + 8, 0, 4);
}

// Per-thread direct-mapped cache of XChaCha20-Poly1305 contexts keyed by 32-byte user key
// for callers that do not pass an explicit `XChaChaCipher*`.
const XChaChaCipher* get_cached_xchacha(const uint8_t* key, size_t key_size) {
    if (key_size != 32) return nullptr;
    struct Slot {
        uint8_t key[32]{};
        bool populated{false};
        std::optional<XChaChaCipher> cipher;
    };
    constexpr size_t kSlots = 8;
    thread_local std::array<Slot, kSlots> cache{};
    uint64_t k0 = 0;
    std::memcpy(&k0, key, sizeof(k0));
    size_t idx = static_cast<size_t>((k0 * 0x9E3779B97F4A7C15ULL) >> 61) & (kSlots - 1);
    auto& slot = cache[idx];
    if (slot.populated && std::memcmp(slot.key, key, 32) == 0) {
        return &(*slot.cipher);
    }
    std::memcpy(slot.key, key, 32);
    slot.cipher.emplace(key, 32);
    slot.populated = slot.cipher->valid();
    return slot.populated ? &(*slot.cipher) : nullptr;
}

// Per-thread direct-mapped cache of AES-128/256-GCM UDP session AEAD contexts keyed by
// `(CipherKind, user_key, 8-byte session_id_be)` to avoid re-deriving the BLAKE3 subkey
// and re-running AES-GCM GHASH key schedule on every packet of an active UDP session.
const AeadCipher& get_session_udp_aead(CipherKind kind, const uint8_t* key, size_t key_size,
                                       const uint8_t salt8[8]) {
    struct Slot {
        CipherKind kind{CipherKind::Aes128Gcm};
        uint8_t key_len{0};
        uint8_t key[32]{};
        uint8_t salt8[8]{};
        bool populated{false};
        std::optional<AeadCipher> cipher;
    };
    constexpr size_t kSlots = 16;
    thread_local std::array<Slot, kSlots> cache{};
    uint64_t sid = 0;
    uint64_t k0 = 0;
    std::memcpy(&sid, salt8, 8);
    std::memcpy(&k0, key, 8);
    size_t idx = static_cast<size_t>(((sid ^ k0) * 0x9E3779B97F4A7C15ULL) >> 60) & (kSlots - 1);
    auto& slot = cache[idx];
    if (slot.populated && slot.kind == kind && slot.key_len == key_size &&
        std::memcmp(slot.salt8, salt8, 8) == 0 && std::memcmp(slot.key, key, key_size) == 0) {
        return *slot.cipher;
    }

    uint8_t subkey[32];
    derive_subkey(key, key_size, salt8, 8, subkey);
    slot.kind = kind;
    slot.key_len = static_cast<uint8_t>(key_size);
    std::memcpy(slot.key, key, key_size);
    std::memcpy(slot.salt8, salt8, 8);
    slot.cipher.emplace(kind, subkey, key_size);
    slot.populated = true;
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return *slot.cipher;
}

std::vector<uint8_t>& tls_udp_scratch() {
    thread_local std::vector<uint8_t> scratch;
    if (scratch.capacity() > 65'536) {
        std::vector<uint8_t>().swap(scratch);
    }
    return scratch;
}

bool skip_socks_address(const uint8_t* data, size_t length, size_t& at, uint16_t& port) {
    if (at >= length) return false;
    switch (data[at]) {
        case 0x01:
            if (length < at + 1 + 4 + 2) return false;
            port = read_u16_be(data + at + 5);
            at += 7;
            return true;
        case 0x03: {
            if (length < at + 2) return false;
            uint8_t name_len = data[at + 1];
            if (name_len == 0 || length < at + 2 + name_len + 2) return false;
            port = read_u16_be(data + at + 2 + name_len);
            at += 2 + name_len + 2;
            return true;
        }
        case 0x04:
            if (length < at + 1 + 16 + 2) return false;
            port = read_u16_be(data + at + 17);
            at += 19;
            return true;
        default:
            return false;
    }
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

std::optional<UdpServerPacketView> parse_udp_server_body_view(uint64_t server_session_id,
                                                              uint64_t packet_id,
                                                              const uint8_t* body,
                                                              size_t body_len) {
    if (body_len < 1 + 8 + 8 + 2 + 4) return std::nullopt;
    if (body[0] != 1) return std::nullopt;
    uint64_t timestamp = read_u64_be(body + 1);
    uint64_t client_session_id = read_u64_be(body + 9);
    uint16_t padding_len = read_u16_be(body + 17);
    size_t at = 19;
    if (body_len < at + padding_len) return std::nullopt;
    at += padding_len;

    uint16_t port = 0;
    if (!skip_socks_address(body, body_len, at, port)) {
        return std::nullopt;
    }

    return UdpServerPacketView{server_session_id, packet_id, timestamp, client_session_id,
                               body + at, body_len - at};
}

}  // namespace

std::optional<Method> parse_method(const std::string& name) {
    std::string lower;
    lower.reserve(name.size());
    for (unsigned char c : name) lower.push_back(static_cast<char>(std::tolower(c)));

    if (lower == "2022-blake3-aes-128-gcm") {
        return Method{"2022-blake3-aes-128-gcm", 16, 16, CipherKind::Aes128Gcm, true,
                      Edition::Ss2022};
    }
    if (lower == "2022-blake3-aes-256-gcm") {
        return Method{"2022-blake3-aes-256-gcm", 32, 32, CipherKind::Aes256Gcm, true,
                      Edition::Ss2022};
    }
    if (lower == "2022-blake3-chacha20-poly1305") {
        return Method{"2022-blake3-chacha20-poly1305", 32, 32, CipherKind::ChaCha20Poly1305, false,
                      Edition::Ss2022};
    }
    if (lower == "aes-128-gcm") {
        return Method{"aes-128-gcm", 16, 16, CipherKind::Aes128Gcm, false, Edition::ClassicAead};
    }
    if (lower == "aes-256-gcm") {
        return Method{"aes-256-gcm", 32, 32, CipherKind::Aes256Gcm, false, Edition::ClassicAead};
    }
    if (lower == "chacha20-ietf-poly1305" || lower == "chacha20-poly1305") {
        return Method{"chacha20-ietf-poly1305", 32, 32, CipherKind::ChaCha20Poly1305, false,
                      Edition::ClassicAead};
    }
    return std::nullopt;
}

bool evp_bytes_to_key(const std::string& password, size_t key_size, std::vector<uint8_t>& out) {
    out.clear();
    if (key_size == 0 || password.empty()) return false;
    out.reserve(key_size);
    uint8_t prev[MD5_DIGEST_LENGTH];
    bool has_prev = false;
    while (out.size() < key_size) {
        MD5_CTX ctx;
        MD5_Init(&ctx);
        if (has_prev) MD5_Update(&ctx, prev, MD5_DIGEST_LENGTH);
        MD5_Update(&ctx, password.data(), password.size());
        MD5_Final(prev, &ctx);
        has_prev = true;
        size_t take = std::min<size_t>(MD5_DIGEST_LENGTH, key_size - out.size());
        out.insert(out.end(), prev, prev + take);
    }
    OPENSSL_cleanse(prev, sizeof(prev));
    return true;
}

bool derive_classic_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                           size_t salt_size, uint8_t* out) {
    static constexpr uint8_t kInfo[] = "ss-subkey";
    return HKDF(out, key_size, EVP_sha1(), key, key_size, salt, salt_size, kInfo,
                sizeof(kInfo) - 1) == 1;
}

void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out) {
    derive_from_template(session_subkey_template(), key, key_size, salt, salt_size, out);
}

bool derive_session_subkey(const Method& method, const uint8_t* key, size_t key_size,
                           const uint8_t* salt, size_t salt_size, uint8_t* out) {
    if (method.is_classic()) {
        return derive_classic_subkey(key, key_size, salt, salt_size, out);
    }
    derive_subkey(key, key_size, salt, salt_size, out);
    return true;
}

void derive_identity_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                            size_t salt_size, uint8_t* out) {
    derive_from_template(identity_subkey_template(), key, key_size, salt, salt_size, out);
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

    if (method.is_classic()) {
        return evp_bytes_to_key(password, method.key_size, user_key);
    }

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

size_t encode_socks_address_to(std::string_view raw_host, uint16_t port, uint8_t* out) {
    std::string_view host = strip_brackets_sv(raw_host);
    if (host.empty() || host.size() > 255) return 0;

    char cstr[256];
    std::memcpy(cstr, host.data(), host.size());
    cstr[host.size()] = '\0';

    size_t pos = 0;
    in_addr v4{};
    if (host.size() < INET_ADDRSTRLEN && ::inet_pton(AF_INET, cstr, &v4) == 1) {
        out[pos++] = 0x01;
        std::memcpy(out + pos, &v4, 4);
        pos += 4;
    } else {
        in6_addr v6{};
        if (host.size() < INET6_ADDRSTRLEN && ::inet_pton(AF_INET6, cstr, &v6) == 1) {
            out[pos++] = 0x04;
            std::memcpy(out + pos, &v6, 16);
            pos += 16;
        } else {
            out[pos++] = 0x03;
            out[pos++] = static_cast<uint8_t>(host.size());
            std::memcpy(out + pos, host.data(), host.size());
            pos += host.size();
        }
    }
    write_u16_be(out + pos, port);
    return pos + 2;
}

bool encode_socks_address(const std::string& raw_host, uint16_t port, std::vector<uint8_t>& out) {
    uint8_t buf[MAX_ENCODED_SOCKS_ADDR_LEN];
    size_t n = encode_socks_address_to(raw_host, port, buf);
    if (n == 0) return false;
    out.insert(out.end(), buf, buf + n);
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
            if (std::memchr(data + at + 2, '\0', name_length) != nullptr) return false;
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

AeadCipher::AeadCipher(const uint8_t* key, size_t key_size)
    : AeadCipher(key_size == 16 ? CipherKind::Aes128Gcm : CipherKind::Aes256Gcm, key, key_size) {}

AeadCipher::AeadCipher(CipherKind kind, const uint8_t* key, size_t key_size) {
    static_assert(sizeof(AeadCtxHolder) <= sizeof(storage_) &&
                  alignof(AeadCtxHolder) <= alignof(std::max_align_t));
    auto* impl = ::new (static_cast<void*>(storage_)) AeadCtxHolder();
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
        impl->ok = EVP_AEAD_CTX_init(&impl->ctx, aead, key, key_size, 16, nullptr) == 1;
    }
}

AeadCipher::~AeadCipher() {
    auto* impl = std::launder(reinterpret_cast<AeadCtxHolder*>(storage_));
    impl->~AeadCtxHolder();
}

bool AeadCipher::seal_to(uint64_t counter, const uint8_t* plaintext, size_t length,
                         const uint8_t* additional, size_t additional_length,
                         uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || out == nullptr) return false;
    uint8_t nonce[12];
    nonce_of(counter, nonce);
    size_t out_length = 0;
    return EVP_AEAD_CTX_seal(&impl->ctx, out, &out_length, length + 16, nonce, sizeof(nonce),
                             plaintext, length, additional, additional_length) == 1 &&
           out_length == length + 16;
}

bool AeadCipher::seal_pair_to(uint64_t counter, const uint8_t* prefix, size_t prefix_len,
                              const uint8_t* payload, size_t payload_len, uint8_t* out) const {
    if (!payload_len) return seal_to(counter, prefix, prefix_len, nullptr, 0, out);
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || !prefix || !payload || !out) return false;
    uint8_t nonce[12];
    nonce_of(counter, nonce);
    CRYPTO_IOVEC pieces[] = {{out, prefix, prefix_len}, {out + prefix_len, payload, payload_len}};
    size_t tag_len = 0;
    return EVP_AEAD_CTX_sealv(&impl->ctx, pieces, 2, out + prefix_len + payload_len, &tag_len,
                              16, nonce, sizeof(nonce), nullptr, 0) == 1 && tag_len == 16;
}

bool AeadCipher::open_to(uint64_t counter, const uint8_t* ciphertext, size_t length,
                         const uint8_t* additional, size_t additional_length,
                         uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || length < 16) return false;
    if (length > 16 && out == nullptr) return false;
    uint8_t nonce[12];
    nonce_of(counter, nonce);
    uint8_t dummy = 0;
    uint8_t* dst = (out != nullptr) ? out : &dummy;
    size_t out_length = 0;
    return EVP_AEAD_CTX_open(&impl->ctx, dst, &out_length, length - 16, nonce, sizeof(nonce),
                             ciphertext, length, additional, additional_length) == 1 &&
           out_length == length - 16;
}

bool AeadCipher::seal_nonce_to(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                               size_t length, uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || out == nullptr) return false;
    size_t out_length = 0;
    return EVP_AEAD_CTX_seal(&impl->ctx, out, &out_length, length + 16, nonce, nonce_len,
                             plaintext, length, nullptr, 0) == 1 &&
           out_length == length + 16;
}

bool AeadCipher::open_nonce_to(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                               size_t length, uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || length < 16) return false;
    if (length > 16 && out == nullptr) return false;
    uint8_t dummy = 0;
    uint8_t* dst = (out != nullptr) ? out : &dummy;
    size_t out_length = 0;
    return EVP_AEAD_CTX_open(&impl->ctx, dst, &out_length, length - 16, nonce, nonce_len,
                             ciphertext, length, nullptr, 0) == 1 &&
           out_length == length - 16;
}

bool AeadCipher::seal(uint64_t counter, const uint8_t* plaintext, size_t length,
                      const uint8_t* additional, size_t additional_length,
                      std::vector<uint8_t>& out) const {
    out.resize(length + 16);
    if (!seal_to(counter, plaintext, length, additional, additional_length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool AeadCipher::open(uint64_t counter, const uint8_t* ciphertext, size_t length,
                      const uint8_t* additional, size_t additional_length,
                      std::vector<uint8_t>& out) const {
    if (length < 16) return false;
    out.resize(length - 16);
    if (!open_to(counter, ciphertext, length, additional, additional_length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool AeadCipher::seal_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                            size_t length, std::vector<uint8_t>& out) const {
    out.resize(length + 16);
    if (!seal_nonce_to(nonce, nonce_len, plaintext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool AeadCipher::open_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                            size_t length, std::vector<uint8_t>& out) const {
    if (length < 16) return false;
    out.resize(length - 16);
    if (!open_nonce_to(nonce, nonce_len, ciphertext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

XChaChaCipher::XChaChaCipher(const uint8_t* key, size_t key_size) {
    static_assert(sizeof(AeadCtxHolder) <= sizeof(storage_) &&
                  alignof(AeadCtxHolder) <= alignof(std::max_align_t));
    auto* impl = ::new (static_cast<void*>(storage_)) AeadCtxHolder();
    if (key != nullptr && key_size == 32) {
        impl->ok = EVP_AEAD_CTX_init(&impl->ctx, EVP_aead_xchacha20_poly1305(), key, key_size, 16,
                                     nullptr) == 1;
    }
}

XChaChaCipher::~XChaChaCipher() {
    auto* impl = std::launder(reinterpret_cast<AeadCtxHolder*>(storage_));
    impl->~AeadCtxHolder();
}

bool XChaChaCipher::valid() const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    return impl->ok;
}

bool XChaChaCipher::seal_to(const uint8_t nonce[24], const uint8_t* plaintext, size_t length,
                            uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || out == nullptr) return false;
    size_t out_len = 0;
    return EVP_AEAD_CTX_seal(&impl->ctx, out, &out_len, length + 16, nonce, 24, plaintext, length,
                             nullptr, 0) == 1 &&
           out_len == length + 16;
}

bool XChaChaCipher::open_to(const uint8_t nonce[24], const uint8_t* ciphertext, size_t length,
                            uint8_t* out) const {
    const auto* impl = std::launder(reinterpret_cast<const AeadCtxHolder*>(storage_));
    if (!impl->ok || length < 16) return false;
    if (length > 16 && out == nullptr) return false;
    uint8_t dummy = 0;
    uint8_t* dst = (out != nullptr) ? out : &dummy;
    size_t out_len = 0;
    return EVP_AEAD_CTX_open(&impl->ctx, dst, &out_len, length - 16, nonce, 24, ciphertext, length,
                             nullptr, 0) == 1 &&
           out_len == length - 16;
}

std::optional<HeaderStart> parse_header_start(const uint8_t* data, size_t length) {
    if (data == nullptr || length < 1 + 8 + 2) return std::nullopt;
    HeaderStart header;
    header.type = data[0];
    if (header.type != 0) return std::nullopt;
    header.timestamp = read_u64_be(data + 1);
    header.length = read_u16_be(data + 9);
    return header;
}

std::optional<HeaderStart> parse_header_start(const std::vector<uint8_t>& chunk) {
    return parse_header_start(chunk.data(), chunk.size());
}

std::optional<Request> parse_request(const uint8_t* data, size_t length) {
    if (data == nullptr || length < 1 + 1 + 2) return std::nullopt;
    size_t at = 0;
    Request request;
    if (!decode_socks_address(data, length, at, request.host, request.port)) {
        return std::nullopt;
    }
    if (request.port == 0) return std::nullopt;

    if (length < at + 2) return std::nullopt;
    uint16_t padding_size = read_u16_be(data + at);
    at += 2;
    if (padding_size > MAX_PADDING_SIZE) return std::nullopt;
    if (length < at + padding_size) return std::nullopt;
    at += padding_size;

    // SIP022 §3.1.2 / shadowsocks-rust#2184: padding must be non-zero when
    // the initial payload is empty.
    if (padding_size == 0 && at == length) return std::nullopt;

    request.initial_data.assign(data + at, data + length);
    return request;
}

std::optional<Request> parse_request(const std::vector<uint8_t>& chunk) {
    return parse_request(chunk.data(), chunk.size());
}

// ------------------------ SIP022 UDP Wire Format ----------------------------

bool seal_udp_client_packet_fast(const Method& method, const std::vector<uint8_t>& user_key,
                                 const XChaChaCipher* xchacha,
                                 const std::vector<std::vector<uint8_t>>& identity_keys,
                                 uint64_t client_session_id, uint64_t packet_id,
                                 uint64_t timestamp, std::string_view host, uint16_t port,
                                 const uint8_t* payload, size_t payload_len,
                                 std::vector<uint8_t>& out) {
    if (user_key.size() != method.key_size || port == 0) return false;

    uint8_t addr_buf[MAX_ENCODED_SOCKS_ADDR_LEN];
    size_t addr_len = encode_socks_address_to(host, port, addr_buf);
    if (addr_len == 0) return false;

    uint16_t padding_len = choose_padding_len(payload_len);

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        uint8_t nonce[24];
        if (::getentropy(nonce, sizeof(nonce)) != 0) return false;

        const XChaChaCipher* cipher =
            (xchacha != nullptr) ? xchacha : get_cached_xchacha(user_key.data(), user_key.size());
        if (cipher == nullptr || !cipher->valid()) return false;

        const size_t plain_len = 8 + 8 + 1 + 8 + 2 + padding_len + addr_len + payload_len;
        out.resize(sizeof(nonce) + plain_len + 16);
        std::memcpy(out.data(), nonce, sizeof(nonce));

        uint8_t* p = out.data() + sizeof(nonce);
        write_u64_be(p, client_session_id);
        p += 8;
        write_u64_be(p, packet_id);
        p += 8;
        *p++ = 0;  // CLIENT_SOCKET_TYPE
        write_u64_be(p, timestamp);
        p += 8;
        write_u16_be(p, padding_len);
        p += 2;
        if (padding_len > 0) {
            std::memset(p, 0, padding_len);
            p += padding_len;
        }
        std::memcpy(p, addr_buf, addr_len);
        p += addr_len;
        if (payload_len > 0 && payload != nullptr) {
            std::memcpy(p, payload, payload_len);
        }

        if (!cipher->seal_to(nonce, out.data() + sizeof(nonce), plain_len,
                             out.data() + sizeof(nonce))) {
            out.clear();
            return false;
        }
        return true;
    }

    // AES-128-GCM / AES-256-GCM: 16-byte separate header + optional EIH + AES-GCM body.
    uint8_t header[16];
    write_u64_be(header, client_session_id);
    write_u64_be(header + 8, packet_id);

    const size_t eih_count = method.supports_eih ? identity_keys.size() : 0;
    for (size_t i = 0; i < eih_count; ++i) {
        if (identity_keys[i].size() != method.key_size) return false;
    }

    const size_t prefix_len = 16 + eih_count * 16;
    const size_t body_len = 1 + 8 + 2 + padding_len + addr_len + payload_len;
    out.resize(prefix_len + body_len + 16);

    const auto& outer_psk = identity_keys.empty() ? user_key : identity_keys[0];
    if (!aes_ecb_encrypt_block(outer_psk.data(), outer_psk.size(), header, out.data())) {
        out.clear();
        return false;
    }

    for (size_t i = 0; i < eih_count; ++i) {
        const auto& ipsk = identity_keys[i];
        const auto& ipskn = (i + 1 < eih_count) ? identity_keys[i + 1] : user_key;
        uint8_t xored[16];
        identity_hash16(ipskn.data(), ipskn.size(), xored);
        for (int j = 0; j < 16; ++j) xored[j] ^= header[j];
        if (!aes_ecb_encrypt_block(ipsk.data(), ipsk.size(), xored, out.data() + 16 + i * 16)) {
            out.clear();
            return false;
        }
    }

    uint8_t* p = out.data() + prefix_len;
    *p++ = 0;  // CLIENT_SOCKET_TYPE
    write_u64_be(p, timestamp);
    p += 8;
    write_u16_be(p, padding_len);
    p += 2;
    if (padding_len > 0) {
        std::memset(p, 0, padding_len);
        p += padding_len;
    }
    std::memcpy(p, addr_buf, addr_len);
    p += addr_len;
    if (payload_len > 0 && payload != nullptr) {
        std::memcpy(p, payload, payload_len);
    }

    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key.data(), user_key.size(), header);
    if (!aead.seal_nonce_to(header + 4, 12, out.data() + prefix_len, body_len,
                            out.data() + prefix_len)) {
        out.clear();
        return false;
    }
    return true;
}

bool seal_udp_client_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            const std::vector<std::vector<uint8_t>>& identity_keys,
                            uint64_t client_session_id, uint64_t packet_id, uint64_t timestamp,
                            const std::string& host, uint16_t port, const uint8_t* payload,
                            size_t payload_len, std::vector<uint8_t>& out) {
    return seal_udp_client_packet_fast(method, user_key, nullptr, identity_keys, client_session_id,
                                       packet_id, timestamp, host, port, payload, payload_len, out);
}

std::optional<UdpClientPacket> open_udp_client_packet_direct_fast(
    const Method& method, const std::vector<uint8_t>& key, const XChaChaCipher* xchacha,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch) {
    if (key.size() != method.key_size) return std::nullopt;

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        if (length < 24 + 16 + 1 + 8 + 2 + 4 + 16) return std::nullopt;
        const XChaChaCipher* cipher =
            (xchacha != nullptr) ? xchacha : get_cached_xchacha(key.data(), key.size());
        if (cipher == nullptr || !cipher->valid()) return std::nullopt;

        const size_t plain_len = length - 24 - 16;
        if (scratch.size() < plain_len) scratch.resize(plain_len);
        if (!cipher->open_to(data, data + 24, length - 24, scratch.data())) {
            return std::nullopt;
        }
        if (plain_len < 16) return std::nullopt;
        uint64_t session_id = read_u64_be(scratch.data());
        uint64_t packet_id = read_u64_be(scratch.data() + 8);
        return parse_udp_client_body(session_id, packet_id, scratch.data() + 16, plain_len - 16);
    }

    if (length < 16 + 1 + 8 + 2 + 4 + 16) return std::nullopt;
    uint8_t header[16];
    if (!aes_ecb_decrypt_block(key.data(), key.size(), data, header)) return std::nullopt;
    uint64_t session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);

    const size_t body_len = length - 16 - 16;
    if (scratch.size() < body_len) scratch.resize(body_len);
    const AeadCipher& aead = get_session_udp_aead(method.kind, key.data(), key.size(), header);
    if (!aead.open_nonce_to(header + 4, 12, data + 16, length - 16, scratch.data())) {
        return std::nullopt;
    }
    return parse_udp_client_body(session_id, packet_id, scratch.data(), body_len);
}

std::optional<UdpClientPacket> open_udp_client_packet_direct(
    const Method& method, const std::vector<uint8_t>& key, const uint8_t* data, size_t length) {
    return open_udp_client_packet_direct_fast(method, key, nullptr, data, length,
                                              tls_udp_scratch());
}

std::optional<std::pair<std::array<uint8_t, 16>, UdpClientPacket>> open_udp_client_packet_eih_fast(
    const Method& method, const std::vector<uint8_t>& server_key,
    const std::function<const std::vector<uint8_t>*(const std::array<uint8_t, 16>&)>&
        lookup_user_key,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch) {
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

    const std::vector<uint8_t>* user_key = lookup_user_key(user_hash);
    if (user_key == nullptr || user_key->size() != method.key_size) return std::nullopt;

    uint64_t session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);
    const size_t body_len = length - 32 - 16;
    if (scratch.size() < body_len) scratch.resize(body_len);
    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key->data(), user_key->size(), header);
    if (!aead.open_nonce_to(header + 4, 12, data + 32, length - 32, scratch.data())) {
        return std::nullopt;
    }
    auto parsed = parse_udp_client_body(session_id, packet_id, scratch.data(), body_len);
    if (!parsed.has_value()) return std::nullopt;
    return std::make_pair(user_hash, std::move(*parsed));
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

    auto& scratch = tls_udp_scratch();
    uint64_t session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);
    const size_t body_len = length - 32 - 16;
    if (scratch.size() < body_len) scratch.resize(body_len);
    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key->data(), user_key->size(), header);
    if (!aead.open_nonce_to(header + 4, 12, data + 32, length - 32, scratch.data())) {
        return std::nullopt;
    }
    auto parsed = parse_udp_client_body(session_id, packet_id, scratch.data(), body_len);
    if (!parsed.has_value()) return std::nullopt;
    return std::make_pair(user_hash, std::move(*parsed));
}

bool seal_udp_server_packet_fast(const Method& method, const std::vector<uint8_t>& user_key,
                                 const XChaChaCipher* xchacha, uint64_t server_session_id,
                                 uint64_t packet_id, uint64_t timestamp,
                                 uint64_t client_session_id, std::string_view host, uint16_t port,
                                 const uint8_t* payload, size_t payload_len,
                                 std::vector<uint8_t>& out) {
    if (user_key.size() != method.key_size) return false;

    uint8_t addr_buf[MAX_ENCODED_SOCKS_ADDR_LEN];
    size_t addr_len = encode_socks_address_to(host, port, addr_buf);
    if (addr_len == 0) return false;

    uint16_t padding_len = choose_padding_len(payload_len);

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        uint8_t nonce[24];
        if (::getentropy(nonce, sizeof(nonce)) != 0) return false;

        const XChaChaCipher* cipher =
            (xchacha != nullptr) ? xchacha : get_cached_xchacha(user_key.data(), user_key.size());
        if (cipher == nullptr || !cipher->valid()) return false;

        const size_t plain_len = 8 + 8 + 1 + 8 + 8 + 2 + padding_len + addr_len + payload_len;
        out.resize(sizeof(nonce) + plain_len + 16);
        std::memcpy(out.data(), nonce, sizeof(nonce));

        uint8_t* p = out.data() + sizeof(nonce);
        write_u64_be(p, server_session_id);
        p += 8;
        write_u64_be(p, packet_id);
        p += 8;
        *p++ = 1;  // SERVER_SOCKET_TYPE
        write_u64_be(p, timestamp);
        p += 8;
        write_u64_be(p, client_session_id);
        p += 8;
        write_u16_be(p, padding_len);
        p += 2;
        if (padding_len > 0) {
            std::memset(p, 0, padding_len);
            p += padding_len;
        }
        std::memcpy(p, addr_buf, addr_len);
        p += addr_len;
        if (payload_len > 0 && payload != nullptr) {
            std::memcpy(p, payload, payload_len);
        }

        if (!cipher->seal_to(nonce, out.data() + sizeof(nonce), plain_len,
                             out.data() + sizeof(nonce))) {
            out.clear();
            return false;
        }
        return true;
    }

    uint8_t header[16];
    write_u64_be(header, server_session_id);
    write_u64_be(header + 8, packet_id);

    const size_t body_len = 1 + 8 + 8 + 2 + padding_len + addr_len + payload_len;
    out.resize(16 + body_len + 16);

    if (!aes_ecb_encrypt_block(user_key.data(), user_key.size(), header, out.data())) {
        out.clear();
        return false;
    }

    uint8_t* p = out.data() + 16;
    *p++ = 1;  // SERVER_SOCKET_TYPE
    write_u64_be(p, timestamp);
    p += 8;
    write_u64_be(p, client_session_id);
    p += 8;
    write_u16_be(p, padding_len);
    p += 2;
    if (padding_len > 0) {
        std::memset(p, 0, padding_len);
        p += padding_len;
    }
    std::memcpy(p, addr_buf, addr_len);
    p += addr_len;
    if (payload_len > 0 && payload != nullptr) {
        std::memcpy(p, payload, payload_len);
    }

    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key.data(), user_key.size(), header);
    if (!aead.seal_nonce_to(header + 4, 12, out.data() + 16, body_len, out.data() + 16)) {
        out.clear();
        return false;
    }
    return true;
}

bool seal_udp_server_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            uint64_t server_session_id, uint64_t packet_id, uint64_t timestamp,
                            uint64_t client_session_id, const std::string& host, uint16_t port,
                            const uint8_t* payload, size_t payload_len, std::vector<uint8_t>& out) {
    return seal_udp_server_packet_fast(method, user_key, nullptr, server_session_id, packet_id,
                                       timestamp, client_session_id, host, port, payload,
                                       payload_len, out);
}

std::optional<UdpServerPacketView> open_udp_server_packet_view(
    const Method& method, const std::vector<uint8_t>& user_key, const XChaChaCipher* xchacha,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch) {
    if (user_key.size() != method.key_size) return std::nullopt;

    if (method.kind == CipherKind::ChaCha20Poly1305) {
        if (length < 24 + 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
        const XChaChaCipher* cipher =
            (xchacha != nullptr) ? xchacha : get_cached_xchacha(user_key.data(), user_key.size());
        if (cipher == nullptr || !cipher->valid()) return std::nullopt;

        const size_t plain_len = length - 24 - 16;
        if (scratch.size() < plain_len) scratch.resize(plain_len);
        if (!cipher->open_to(data, data + 24, length - 24, scratch.data())) {
            return std::nullopt;
        }
        if (plain_len < 16) return std::nullopt;
        uint64_t server_session_id = read_u64_be(scratch.data());
        uint64_t packet_id = read_u64_be(scratch.data() + 8);
        return parse_udp_server_body_view(server_session_id, packet_id, scratch.data() + 16,
                                          plain_len - 16);
    }

    if (length < 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
    uint8_t header[16];
    if (!aes_ecb_decrypt_block(user_key.data(), user_key.size(), data, header)) return std::nullopt;
    uint64_t server_session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);

    const size_t body_len = length - 16 - 16;
    if (scratch.size() < body_len) scratch.resize(body_len);
    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key.data(), user_key.size(), header);
    if (!aead.open_nonce_to(header + 4, 12, data + 16, length - 16, scratch.data())) {
        return std::nullopt;
    }
    return parse_udp_server_body_view(server_session_id, packet_id, scratch.data(), body_len);
}

std::optional<UdpServerPacket> open_udp_server_packet(const Method& method,
                                                      const std::vector<uint8_t>& user_key,
                                                      const uint8_t* data, size_t length) {
    if (user_key.size() != method.key_size) return std::nullopt;

    auto& scratch = tls_udp_scratch();
    if (method.kind == CipherKind::ChaCha20Poly1305) {
        if (length < 24 + 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
        const XChaChaCipher* cipher = get_cached_xchacha(user_key.data(), user_key.size());
        if (cipher == nullptr || !cipher->valid()) return std::nullopt;

        const size_t plain_len = length - 24 - 16;
        if (scratch.size() < plain_len) scratch.resize(plain_len);
        if (!cipher->open_to(data, data + 24, length - 24, scratch.data())) {
            return std::nullopt;
        }
        if (plain_len < 16) return std::nullopt;
        uint64_t server_session_id = read_u64_be(scratch.data());
        uint64_t packet_id = read_u64_be(scratch.data() + 8);
        return parse_udp_server_body(server_session_id, packet_id, scratch.data() + 16,
                                     plain_len - 16);
    }

    if (length < 16 + 1 + 8 + 8 + 2 + 4 + 16) return std::nullopt;
    uint8_t header[16];
    if (!aes_ecb_decrypt_block(user_key.data(), user_key.size(), data, header)) return std::nullopt;
    uint64_t server_session_id = read_u64_be(header);
    uint64_t packet_id = read_u64_be(header + 8);

    const size_t body_len = length - 16 - 16;
    if (scratch.size() < body_len) scratch.resize(body_len);
    const AeadCipher& aead =
        get_session_udp_aead(method.kind, user_key.data(), user_key.size(), header);
    if (!aead.open_nonce_to(header + 4, 12, data + 16, length - 16, scratch.data())) {
        return std::nullopt;
    }
    return parse_udp_server_body(server_session_id, packet_id, scratch.data(), body_len);
}

bool seal_classic_udp_packet(const Method& method, const std::vector<uint8_t>& key,
                             std::string_view host, uint16_t port, const uint8_t* payload,
                             size_t payload_len, std::vector<uint8_t>& out) {
    if (!method.is_classic() || key.size() != method.key_size || port == 0) return false;
    uint8_t addr_buf[MAX_ENCODED_SOCKS_ADDR_LEN];
    const size_t addr_len = encode_socks_address_to(host, port, addr_buf);
    if (addr_len == 0) return false;

    const size_t salt_size = method.salt_size;
    const size_t plain_len = addr_len + payload_len;
    if (salt_size + plain_len + 16 > 65'535) return false;

    out.resize(salt_size + plain_len + 16);
    if (::getentropy(out.data(), salt_size) != 0) return false;

    uint8_t subkey[32];
    if (!derive_classic_subkey(key.data(), key.size(), out.data(), salt_size, subkey)) {
        return false;
    }

    uint8_t* plain_dst = out.data() + salt_size;
    std::memcpy(plain_dst, addr_buf, addr_len);
    if (payload_len > 0 && payload != nullptr) {
        std::memcpy(plain_dst + addr_len, payload, payload_len);
    }

    AeadCipher aead(method.kind, subkey, method.key_size);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return aead.seal_to(0, plain_dst, plain_len, nullptr, 0, plain_dst);
}

std::optional<ClassicUdpPacketView> open_classic_udp_packet_view(
    const Method& method, const std::vector<uint8_t>& key, const uint8_t* data, size_t length,
    std::vector<uint8_t>& scratch) {
    if (!method.is_classic() || key.size() != method.key_size || data == nullptr) {
        return std::nullopt;
    }
    const size_t salt_size = method.salt_size;
    if (length < salt_size + 16 + 7) return std::nullopt;

    uint8_t subkey[32];
    if (!derive_classic_subkey(key.data(), key.size(), data, salt_size, subkey)) {
        return std::nullopt;
    }
    const size_t cipher_len = length - salt_size;
    const size_t plain_len = cipher_len - 16;
    if (scratch.size() < plain_len) scratch.resize(plain_len);

    AeadCipher aead(method.kind, subkey, method.key_size);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    if (!aead.open_to(0, data + salt_size, cipher_len, nullptr, 0, scratch.data())) {
        return std::nullopt;
    }

    size_t at = 0;
    std::string host;
    uint16_t port = 0;
    if (!decode_socks_address(scratch.data(), plain_len, at, host, port)) {
        return std::nullopt;
    }
    return ClassicUdpPacketView{std::move(host), port, scratch.data() + at, plain_len - at};
}

ClassicSaltBloomFilter::ClassicSaltBloomFilter(size_t num_bits, size_t max_per_gen)
    : num_bits_(std::max<size_t>(64, ((num_bits + 63) / 64) * 64)),
      max_per_gen_(std::max<size_t>(1, max_per_gen)) {
    if (::getentropy(seed_.data(), seed_.size()) != 0) {
        // Fallback deterministic non-zero seed if getentropy ever fails.
        for (size_t i = 0; i < seed_.size(); ++i) seed_[i] = static_cast<uint8_t>(0xA5u ^ i);
    }
}

bool ClassicSaltBloomFilter::check_and_insert(const uint8_t* salt, size_t salt_len) {
    if (salt == nullptr || salt_len == 0) return false;

    const size_t words = num_bits_ / 64;
    if (curr_.empty()) {
        curr_.assign(words, 0);
        prev_.assign(words, 0);
    }

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, seed_.data(), seed_.size());
    blake3_hasher_update(&hasher, salt, salt_len);
    uint8_t digest[16];
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));

    uint64_t h1 = 0;
    uint64_t h2 = 0;
    std::memcpy(&h1, digest, 8);
    std::memcpy(&h2, digest + 8, 8);
    if (h2 == 0) h2 = 0x9e3779b97f4a7c15ULL;

    size_t positions[kHashes];
    bool in_curr = true;
    bool in_prev = true;
    for (size_t i = 0; i < kHashes; ++i) {
        size_t bit = static_cast<size_t>((h1 + i * h2) % num_bits_);
        positions[i] = bit;
        const size_t word = bit >> 6;
        const uint64_t mask = 1ULL << (bit & 63u);
        if ((curr_[word] & mask) == 0) in_curr = false;
        if ((prev_[word] & mask) == 0) in_prev = false;
    }
    if (in_curr || in_prev) return false;

    if (curr_count_ >= max_per_gen_) {
        std::swap(prev_, curr_);
        std::fill(curr_.begin(), curr_.end(), 0);
        curr_count_ = 0;
    }
    for (size_t i = 0; i < kHashes; ++i) {
        const size_t bit = positions[i];
        curr_[bit >> 6] |= (1ULL << (bit & 63u));
    }
    ++curr_count_;
    return true;
}

}  // namespace kerlico::ss2022
