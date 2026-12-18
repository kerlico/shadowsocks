#pragma once

/// Shadowsocks 2022 (SIP022 AEAD-2022 edition) server-side crypto.
///
/// Wire format follows the official implementation (shadowsocks-rust,
/// crates/shadowsocks-crypto v2 + relay/tcprelay/aead_2022.rs):
///
///   TCP stream:  salt | EIH? | sealed_header  where sealed_header decrypts to
///     stream_type(1) | timestamp(8, big-endian) | length(2)
///   and `length` covers the first payload chunk:
///     sealed_chunk -> addr | padding_size(2) | padding | initial-data
///
///   Session subkey = blake3 derive_key("shadowsocks 2022 session subkey",
///                                      key || salt)
///   (official BLAKE3_KEY_DERIVE_CONTEXT and [key, salt].concat order,
///    crates/shadowsocks-crypto 0.8.0 src/v2/tcp/mod.rs).
///
///   Address types: 0x01 IPv4, 0x03 domain, 0x04 IPv6 (SOCKS5_ADDR_TYPE_*).
///   Timestamp window: 30 seconds either way (SERVER_STREAM_TIMESTAMP_MAX_DIFF).

#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::ss2022 {

// The 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm ciphers.
struct Method {
    const char* name;
    size_t key_size;   // 16 or 32 bytes
    size_t salt_size;  // 16 or 32 bytes
};

// Only the two 2022 ciphers are valid; older shadowsocks is out of scope.
std::optional<Method> parse_method(const std::string& name);

// Session subkey: blake3 derive_key over (key || salt) with the official
// context string. `out` holds key_size bytes.
void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out);

// The timestamp window the server accepts (seconds either direction).
constexpr uint64_t TIMESTAMP_MAX_DIFF = 30;
// Padding cap for request headers (MAX_PADDING_SIZE in protocol/v2.rs).
constexpr size_t MAX_PADDING_SIZE = 900;

// AES-GCM with the 2022 nonce scheme: 12 bytes, big-endian counter starting
// at 0, incremented per message.
class AeadCipher {
public:
    AeadCipher(const uint8_t* key, size_t key_size);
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

// Parses the decrypted header start (1 + 8 + 2 bytes).
std::optional<HeaderStart> parse_header_start(const std::vector<uint8_t>& chunk);

// The first payload chunk after decryption: target address, optional
// padding, then the initial data.
struct Request {
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> initial_data;
};

// Parses the decrypted payload chunk. `chunk` must hold exactly `length`
// bytes (the header's length field).
std::optional<Request> parse_request(const std::vector<uint8_t>& chunk);

}  // namespace kerlico::ss2022
