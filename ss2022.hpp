#pragma once

/// Shadowsocks 2022 (SIP022 AEAD-2022 edition) crypto and wire-format primitives.
///
/// Wire format follows the official implementation (shadowsocks-rust,
/// crates/shadowsocks-crypto v2 + relay/{tcprelay,udprelay}/aead_2022.rs):
///
///   Ciphers:
///     - 2022-blake3-aes-128-gcm       (16-byte key, 16-byte salt, EIH capable)
///     - 2022-blake3-aes-256-gcm       (32-byte key, 32-byte salt, EIH capable)
///     - 2022-blake3-chacha20-poly1305 (32-byte key, 32-byte salt, XChaCha20 on UDP)
///
///   TCP stream:
///     Request:  salt | EIH? | AEAD(0, type=0 | timestamp(8 BE) | length(2 BE))
///                           | AEAD(1, addr | padding_len(2 BE) | padding | initial_data)
///     Response: salt | AEAD(0, type=1 | timestamp(8 BE) | req_salt | length(2 BE))
///                    | AEAD(1, first_reply_chunk)
///     Chunks:   AEAD(2n, len(2 BE)) | AEAD(2n+1, data)
///     TCP AEAD nonce: 12-byte little-endian counter starting at 0.
///
///   Session subkey = blake3 derive_key("shadowsocks 2022 session subkey", key || salt)
///   Identity subkey = blake3 derive_key("shadowsocks 2022 identity subkey", key || salt)
///
///   Address types: 0x01 IPv4, 0x03 domain, 0x04 IPv6 (SOCKS5_ADDR_TYPE_*).
///   Timestamp window: 30 seconds either way (SERVER_STREAM_TIMESTAMP_MAX_DIFF).

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace kerlico::ss2022 {

enum class CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
};

struct Method {
    const char* name{nullptr};
    size_t key_size{0};   // 16 or 32 bytes
    size_t salt_size{0};  // 16 or 32 bytes
    CipherKind kind{CipherKind::Aes128Gcm};
    bool supports_eih{false};
};

// Parses the three official SIP022 AEAD-2022 ciphers; older shadowsocks is rejected.
std::optional<Method> parse_method(const std::string& name);

// Session subkey: blake3 derive_key("shadowsocks 2022 session subkey", key || salt).
void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out);

// EIH identity subkey: blake3 derive_key("shadowsocks 2022 identity subkey", key || salt).
void derive_identity_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                            size_t salt_size, uint8_t* out);

// First 16 bytes of BLAKE3::hash(key) used as user identity hash in EIH.
void identity_hash16(const uint8_t* key, size_t key_size, uint8_t out[16]);

// Single-block AES-128/256-ECB operations used for SIP022 EIH and UDP separate headers.
bool aes_ecb_encrypt_block(const uint8_t* key, size_t key_size, const uint8_t in[16],
                           uint8_t out[16]);
bool aes_ecb_decrypt_block(const uint8_t* key, size_t key_size, const uint8_t in[16],
                           uint8_t out[16]);

// Decodes a hex or base64 key of exact `expected_len` bytes.
bool parse_key_material(const std::string& text, size_t expected_len, std::vector<uint8_t>& out);

// Decodes a single PSK or `iPSK1:iPSK2:...:uPSK` password chain for `method`.
bool parse_password_keys(const Method& method, const std::string& password,
                         std::vector<uint8_t>& user_key,
                         std::vector<std::vector<uint8_t>>& identity_keys);

// Encodes/decodes SOCKS5-style target addresses (0x01 IPv4, 0x03 domain, 0x04 IPv6).
bool encode_socks_address(const std::string& host, uint16_t port, std::vector<uint8_t>& out);
bool decode_socks_address(const uint8_t* data, size_t length, size_t& offset,
                          std::string& host, uint16_t& port);

// The timestamp window the server and client accept (seconds either direction).
constexpr uint64_t TIMESTAMP_MAX_DIFF = 30;
// Padding cap for request headers (MAX_PADDING_SIZE in protocol/v2.rs).
constexpr size_t MAX_PADDING_SIZE = 900;

// AEAD cipher (AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305) with the official
// SIP022 12-byte little-endian counter nonce scheme starting at 0.
class AeadCipher {
public:
    AeadCipher(const uint8_t* key, size_t key_size);
    AeadCipher(CipherKind kind, const uint8_t* key, size_t key_size);
    ~AeadCipher();
    AeadCipher(const AeadCipher&) = delete;
    AeadCipher& operator=(const AeadCipher&) = delete;

    bool seal(uint64_t counter, const uint8_t* plaintext, size_t length,
              const uint8_t* additional, size_t additional_length,
              std::vector<uint8_t>& out);

    // `ciphertext` includes its trailing 16-byte tag.
    bool open(uint64_t counter, const uint8_t* ciphertext, size_t length,
              const uint8_t* additional, size_t additional_length,
              std::vector<uint8_t>& out);

    // Explicit 12-byte nonce variants (used by AES-GCM UDP separate-header nonce).
    bool seal_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                    size_t length, std::vector<uint8_t>& out);
    bool open_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                    size_t length, std::vector<uint8_t>& out);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// The decrypted first header: stream type, timestamp, next-chunk length.
struct HeaderStart {
    uint8_t type{};
    uint64_t timestamp{};
    uint16_t length{};
};

// Parses the decrypted client header start (1 + 8 + 2 bytes).
std::optional<HeaderStart> parse_header_start(const std::vector<uint8_t>& chunk);

// The first payload chunk after decryption: target address, optional
// padding, then the initial data.
struct Request {
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> initial_data;
};

// Parses the decrypted payload chunk. `chunk` must hold `length` bytes.
std::optional<Request> parse_request(const std::vector<uint8_t>& chunk);

// ------------------------ SIP022 UDP Wire Format ----------------------------

struct UdpClientPacket {
    uint64_t client_session_id{};
    uint64_t packet_id{};
    uint64_t timestamp{};
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> payload;
};

struct UdpServerPacket {
    uint64_t server_session_id{};
    uint64_t packet_id{};
    uint64_t timestamp{};
    uint64_t client_session_id{};
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> payload;
};

bool seal_udp_client_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            const std::vector<std::vector<uint8_t>>& identity_keys,
                            uint64_t client_session_id, uint64_t packet_id, uint64_t timestamp,
                            const std::string& host, uint16_t port, const uint8_t* payload,
                            size_t payload_len, std::vector<uint8_t>& out);

std::optional<UdpClientPacket> open_udp_client_packet_direct(
    const Method& method, const std::vector<uint8_t>& key, const uint8_t* data, size_t length);

std::optional<std::pair<std::array<uint8_t, 16>, UdpClientPacket>> open_udp_client_packet_eih(
    const Method& method, const std::vector<uint8_t>& server_key,
    const std::function<std::optional<std::vector<uint8_t>>(const std::array<uint8_t, 16>&)>&
        lookup_user_key,
    const uint8_t* data, size_t length);

bool seal_udp_server_packet(const Method& method, const std::vector<uint8_t>& user_key,
                            uint64_t server_session_id, uint64_t packet_id, uint64_t timestamp,
                            uint64_t client_session_id, const std::string& host, uint16_t port,
                            const uint8_t* payload, size_t payload_len, std::vector<uint8_t>& out);

std::optional<UdpServerPacket> open_udp_server_packet(const Method& method,
                                                      const std::vector<uint8_t>& user_key,
                                                      const uint8_t* data, size_t length);

}  // namespace kerlico::ss2022
