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
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kerlico::ss2022 {

enum class CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
};

enum class Edition {
    Ss2022,
    ClassicAead,
};

struct Method {
    const char* name{nullptr};
    size_t key_size{0};   // 16 or 32 bytes
    size_t salt_size{0};  // 16 or 32 bytes
    CipherKind kind{CipherKind::Aes128Gcm};
    bool supports_eih{false};
    Edition edition{Edition::Ss2022};

    bool is_classic() const noexcept { return edition == Edition::ClassicAead; }
};

// Parses official SIP022 AEAD-2022 ciphers and classic SIP004 AEAD ciphers
// (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`); legacy stream ciphers are rejected.
std::optional<Method> parse_method(const std::string& name);

// Classic Shadowsocks EVP_BytesToKey (MD5) master key derivation from UTF-8 password.
bool evp_bytes_to_key(const std::string& password, size_t key_size, std::vector<uint8_t>& out);

// Classic Shadowsocks AEAD subkey: HKDF-SHA1(ikm=key, salt=salt, info="ss-subkey").
bool derive_classic_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                           size_t salt_size, uint8_t* out);

// Session subkey: blake3 derive_key("shadowsocks 2022 session subkey", key || salt).
void derive_subkey(const uint8_t* key, size_t key_size, const uint8_t* salt,
                   size_t salt_size, uint8_t* out);

// Dispatches to HKDF-SHA1 for classic AEAD or BLAKE3 for SIP022.
bool derive_session_subkey(const Method& method, const uint8_t* key, size_t key_size,
                           const uint8_t* salt, size_t salt_size, uint8_t* out);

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
constexpr size_t MAX_ENCODED_SOCKS_ADDR_LEN = 1 + 1 + 255 + 2;
size_t encode_socks_address_to(std::string_view host, uint16_t port, uint8_t* out);
bool encode_socks_address(const std::string& host, uint16_t port, std::vector<uint8_t>& out);
bool decode_socks_address(const uint8_t* data, size_t length, size_t& offset,
                          std::string& host, uint16_t& port);

// The timestamp window the server and client accept (seconds either direction).
constexpr uint64_t TIMESTAMP_MAX_DIFF = 30;
// Padding cap for request headers (MAX_PADDING_SIZE in protocol/v2.rs).
constexpr size_t MAX_PADDING_SIZE = 900;

// AEAD cipher (AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305) with the official
// SIP022 12-byte little-endian counter nonce scheme starting at 0.
// Uses inline storage so stack/member instances perform zero heap allocations.
class AeadCipher {
public:
    AeadCipher(const uint8_t* key, size_t key_size);
    AeadCipher(CipherKind kind, const uint8_t* key, size_t key_size);
    ~AeadCipher();
    AeadCipher(const AeadCipher&) = delete;
    AeadCipher& operator=(const AeadCipher&) = delete;

    // Zero-allocation raw buffer AEAD operations.
    // `seal_to` writes `length + 16` bytes to `out` (`out` may alias `plaintext`).
    bool seal_to(uint64_t counter, const uint8_t* plaintext, size_t length,
                 const uint8_t* additional, size_t additional_length,
                 uint8_t* out) const;

    // `ciphertext` includes its trailing 16-byte tag (`length >= 16`).
    // `open_to` writes `length - 16` bytes to `out` (`out` may alias `ciphertext`).
    bool open_to(uint64_t counter, const uint8_t* ciphertext, size_t length,
                 const uint8_t* additional, size_t additional_length,
                 uint8_t* out) const;

    // Seal two disjoint inputs as one record, with a contiguous output and tag.
    bool seal_pair_to(uint64_t counter, const uint8_t* prefix, size_t prefix_len,
                      const uint8_t* payload, size_t payload_len, uint8_t* out) const;

    bool seal_nonce_to(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                       size_t length, uint8_t* out) const;
    bool open_nonce_to(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                       size_t length, uint8_t* out) const;

    bool seal(uint64_t counter, const uint8_t* plaintext, size_t length,
              const uint8_t* additional, size_t additional_length,
              std::vector<uint8_t>& out) const;

    // `ciphertext` includes its trailing 16-byte tag.
    bool open(uint64_t counter, const uint8_t* ciphertext, size_t length,
              const uint8_t* additional, size_t additional_length,
              std::vector<uint8_t>& out) const;

    // Explicit 12-byte nonce variants (used by AES-GCM UDP separate-header nonce).
    bool seal_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* plaintext,
                    size_t length, std::vector<uint8_t>& out) const;
    bool open_nonce(const uint8_t* nonce, size_t nonce_len, const uint8_t* ciphertext,
                    size_t length, std::vector<uint8_t>& out) const;

private:
    alignas(std::max_align_t) std::byte storage_[640];
};

// Pre-initialized XChaCha20-Poly1305 AEAD context for 2022-blake3-chacha20-poly1305 UDP.
// Immutable and thread-safe after construction so one instance can be shared across packets.
class XChaChaCipher {
public:
    XChaChaCipher(const uint8_t* key, size_t key_size);
    ~XChaChaCipher();
    XChaChaCipher(const XChaChaCipher&) = delete;
    XChaChaCipher& operator=(const XChaChaCipher&) = delete;

    bool valid() const;
    // Writes `length + 16` bytes to `out` (`out` may alias `plaintext`).
    bool seal_to(const uint8_t nonce[24], const uint8_t* plaintext, size_t length,
                 uint8_t* out) const;
    // Requires `length >= 16`; writes `length - 16` bytes to `out` (`out` may alias `ciphertext`).
    bool open_to(const uint8_t nonce[24], const uint8_t* ciphertext, size_t length,
                 uint8_t* out) const;

private:
    alignas(std::max_align_t) std::byte storage_[640];
};

// The decrypted first header: stream type, timestamp, next-chunk length.
struct HeaderStart {
    uint8_t type{};
    uint64_t timestamp{};
    uint16_t length{};
};

// Parses the decrypted client header start (1 + 8 + 2 bytes).
std::optional<HeaderStart> parse_header_start(const uint8_t* data, size_t length);
std::optional<HeaderStart> parse_header_start(const std::vector<uint8_t>& chunk);

// The first payload chunk after decryption: target address, optional
// padding, then the initial data.
struct Request {
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> initial_data;
};

// Parses the decrypted payload chunk. `chunk` must hold `length` bytes.
std::optional<Request> parse_request(const uint8_t* data, size_t length);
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

// The payload borrows the caller's scratch buffer until its next use.
struct UdpClientPacketView {
    uint64_t client_session_id{};
    uint64_t packet_id{};
    uint64_t timestamp{};
    std::string host;
    uint16_t port{};
    std::span<const uint8_t> payload;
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

// Zero-copy view into a caller-owned scratch buffer for client UDP receive.
struct UdpServerPacketView {
    uint64_t server_session_id{};
    uint64_t packet_id{};
    uint64_t timestamp{};
    uint64_t client_session_id{};
    const uint8_t* payload{nullptr};
    size_t payload_len{0};
};

// Classic Shadowsocks AEAD UDP wire format (SIP004):
//   [salt (salt_size)] [AEAD(nonce=0, SOCKS5_ADDR || payload)]
struct ClassicUdpPacketView {
    std::string host;
    uint16_t port{0};
    const uint8_t* payload{nullptr};
    size_t payload_len{0};
};

bool seal_classic_udp_packet(const Method& method, const std::vector<uint8_t>& key,
                             std::string_view host, uint16_t port, const uint8_t* payload,
                             size_t payload_len, std::vector<uint8_t>& out);

std::optional<ClassicUdpPacketView> open_classic_udp_packet_view(
    const Method& method, const std::vector<uint8_t>& key, const uint8_t* data, size_t length,
    std::vector<uint8_t>& scratch);

// Fast UDP codecs reusing pre-initialized `XChaChaCipher` and caller scratch buffers.
bool seal_udp_client_packet_fast(const Method& method, const std::vector<uint8_t>& user_key,
                                 const XChaChaCipher* xchacha,
                                 const std::vector<std::vector<uint8_t>>& identity_keys,
                                 uint64_t client_session_id, uint64_t packet_id,
                                 uint64_t timestamp, std::string_view host, uint16_t port,
                                 const uint8_t* payload, size_t payload_len,
                                 std::vector<uint8_t>& out);

std::optional<UdpClientPacketView> open_udp_client_packet_direct_fast(
    const Method& method, const std::vector<uint8_t>& key, const XChaChaCipher* xchacha,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch);

std::optional<std::pair<std::array<uint8_t, 16>, UdpClientPacketView>> open_udp_client_packet_eih_fast(
    const Method& method, const std::vector<uint8_t>& server_key,
    const std::function<const std::vector<uint8_t>*(const std::array<uint8_t, 16>&)>&
        lookup_user_key,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch);

bool seal_udp_server_packet_fast(const Method& method, const std::vector<uint8_t>& user_key,
                                 const XChaChaCipher* xchacha, uint64_t server_session_id,
                                 uint64_t packet_id, uint64_t timestamp,
                                 uint64_t client_session_id, std::string_view host, uint16_t port,
                                 const uint8_t* payload, size_t payload_len,
                                 std::vector<uint8_t>& out);

std::optional<UdpServerPacketView> open_udp_server_packet_view(
    const Method& method, const std::vector<uint8_t>& user_key, const XChaChaCipher* xchacha,
    const uint8_t* data, size_t length, std::vector<uint8_t>& scratch);

// ------------------------ Replay Protection Primitives ----------------------

// 2-generation sliding time-window salt filter: retains salts for at least one
// full rotation window (>= 60s) and never mass-wipes recently seen salts.
// Stores salts inline (<= 64 bytes) so tree nodes perform zero inner heap allocations.
class SaltReplayFilter {
public:
    explicit SaltReplayFilter(
        size_t max_per_gen = 65536,
        std::chrono::seconds rotate_interval = std::chrono::seconds(60))
        : max_per_gen_(max_per_gen > 0 ? max_per_gen : 1),
          rotate_interval_(rotate_interval),
          last_rotate_(std::chrono::steady_clock::now()) {}

    void prune_idle(
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
        if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_ * 2) {
            curr_.clear();
            prev_.clear();
            last_rotate_ = now;
        } else if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_) {
            prev_ = std::move(curr_);
            curr_.clear();
            last_rotate_ = now;
        }
    }

    bool check_and_insert(
        const uint8_t* data, size_t len,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
        if (data == nullptr || len == 0 || len > kMaxInlineSalt) return false;
        if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_ * 2) {
            curr_.clear();
            prev_.clear();
            last_rotate_ = now;
        } else if ((now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_) ||
                   curr_.size() >= max_per_gen_) {
            prev_ = std::move(curr_);
            curr_.clear();
            last_rotate_ = now;
        }
        SaltKey key;
        key.len = static_cast<uint8_t>(len);
        std::memcpy(key.bytes.data(), data, len);
        if (curr_.find(key) != curr_.end() || prev_.find(key) != prev_.end()) {
            return false;
        }
        curr_.insert(key);
        return true;
    }

    bool check_and_insert(
        const std::vector<uint8_t>& salt,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
        return check_and_insert(salt.data(), salt.size(), now);
    }

private:
    static constexpr size_t kMaxInlineSalt = 64;

    struct SaltKey {
        std::array<uint8_t, kMaxInlineSalt> bytes{};
        uint8_t len{0};

        bool operator<(const SaltKey& o) const noexcept {
            if (len != o.len) return len < o.len;
            return std::memcmp(bytes.data(), o.bytes.data(), len) < 0;
        }
    };

    size_t max_per_gen_;
    std::chrono::seconds rotate_interval_;
    std::chrono::steady_clock::time_point last_rotate_;
    std::set<SaltKey> curr_;
    std::set<SaltKey> prev_;
};

// 2-generation Ping-Pong Bloom filter for Classic Shadowsocks AEAD TCP salts.
// Classic SS carries no timestamps, so replay protection must be capacity-driven
// rather than expiring after 60s. Lazy-allocated (0 B until first classic TCP
// connection); default 2 x 512 KiB bitsets (~1 MiB) retain 131K..262K TCP salts
// indefinitely with < 1.2e-5 false-positive rate and a random per-instance seed.
class ClassicSaltBloomFilter {
public:
    explicit ClassicSaltBloomFilter(size_t num_bits = 4 * 1024 * 1024,
                                    size_t max_per_gen = 131072);

    bool check_and_insert(const uint8_t* salt, size_t salt_len);
    bool check_and_insert(const std::vector<uint8_t>& salt) {
        return check_and_insert(salt.data(), salt.size());
    }

private:
    static constexpr size_t kHashes = 7;

    size_t num_bits_;
    size_t max_per_gen_;
    size_t curr_count_{0};
    std::array<uint8_t, 16> seed_{};
    std::vector<uint64_t> curr_;
    std::vector<uint64_t> prev_;
};

// 64-packet sliding bitmap replay window for SIP022 UDP sessions.
struct ReplayWindow {
    uint64_t max_id{0};
    uint64_t bitmap{0};
    bool initialized{false};

    bool accept(uint64_t pkt_id) {
        if (!initialized) {
            initialized = true;
            max_id = pkt_id;
            bitmap = 1ULL;
            return true;
        }
        if (pkt_id > max_id) {
            uint64_t shift = pkt_id - max_id;
            bitmap = (shift >= 64) ? 1ULL : ((bitmap << shift) | 1ULL);
            max_id = pkt_id;
            return true;
        }
        uint64_t diff = max_id - pkt_id;
        if (diff >= 64) return false;
        uint64_t mask = 1ULL << diff;
        if ((bitmap & mask) != 0) return false;
        bitmap |= mask;
        return true;
    }
};

// Tracks the last 2 (server_session_id, ReplayWindow) slots so interleaved or
// reordered packets across server session rotations cannot bypass replay checks.
struct DualSessionReplay {
    struct Slot {
        bool active{false};
        uint64_t session_id{0};
        ReplayWindow replay;
    };
    Slot slots[2]{};

    bool accept(uint64_t session_id, uint64_t packet_id) {
        for (auto& s : slots) {
            if (s.active && s.session_id == session_id) {
                return s.replay.accept(packet_id);
            }
        }
        slots[1] = slots[0];
        slots[0] = Slot{true, session_id, ReplayWindow{}};
        return slots[0].replay.accept(packet_id);
    }
};

}  // namespace kerlico::ss2022
