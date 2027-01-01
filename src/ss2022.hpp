#pragma once

/// Shadowsocks 2022 (SIP022 AEAD-2022 edition) and Classic AEAD (SIP004)
/// crypto and wire-format primitives.
///
/// Wire format follows the official implementation (shadowsocks-rust,
/// crates/shadowsocks-crypto v2 + relay/{tcprelay,udprelay}/aead_2022.rs):
///
///   Ciphers:
///     - 2022-blake3-aes-128-gcm       (16-byte key, 16-byte salt, EIH capable)
///     - 2022-blake3-aes-256-gcm       (32-byte key, 32-byte salt, EIH capable)
///     - 2022-blake3-chacha20-poly1305 (32-byte key, 32-byte salt, XChaCha20 on UDP)
///     - aes-128-gcm                   (16-byte key, 16-byte salt, Classic SIP004)
///     - aes-256-gcm                   (32-byte key, 32-byte salt, Classic SIP004)
///     - chacha20-ietf-poly1305        (32-byte key, 32-byte salt, Classic SIP004)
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

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <new>
#include <optional>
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

// Fills `out[0..len)` from a thread-private 16 KiB SIMD ChaCha20 CSPRNG pool
// reseeded every 256 KiB from BoringSSL `RAND_bytes`.
void fast_random_bytes(uint8_t* out, size_t len) noexcept;

// Computes a single-block keyed BLAKE3 128-bit digest `(h0, h1)` over `(seed16, len, data)`
// for compact 2-generation replay table indexing and fingerprinting.
void hash_keyed_salt_128(const uint8_t seed[16], const uint8_t* data, size_t len,
                         uint64_t& h0_out, uint64_t& h1_out) noexcept;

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
bool validate_socks_address_wire(const uint8_t* data, size_t length, size_t& addr_len_out,
                                 uint16_t& port_out) noexcept;

// The timestamp window the server and client accept (seconds either direction).
constexpr uint64_t TIMESTAMP_MAX_DIFF = 30;

inline bool timestamp_valid(uint64_t stamp, uint64_t now) noexcept {
    return now > stamp ? (now - stamp <= TIMESTAMP_MAX_DIFF)
                       : (stamp - now <= TIMESTAMP_MAX_DIFF);
}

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

// Zero-allocation client UDP view pointing directly at the wire `SOCKS5_ADDR`
// and decrypted payload inside a caller-owned raw scratch slab.
struct UdpRawClientPacketView {
    uint64_t client_session_id{};
    uint64_t packet_id{};
    uint64_t timestamp{};
    const uint8_t* socks_addr{nullptr};
    size_t socks_addr_len{0};
    uint16_t port{0};
    const uint8_t* payload{nullptr};
    size_t payload_len{0};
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

// Zero-allocation raw-slab server UDP codecs (no `std::string`, no `std::vector::resize`
// zero-fill, no `std::function` heap wrapper, and in-place downlink sealing around a
// pre-encoded `SOCKS5_ADDR` header).
std::optional<UdpRawClientPacketView> open_udp_client_packet_direct_raw(
    const Method& method, const uint8_t* key, size_t key_len, const XChaChaCipher* xchacha,
    const uint8_t* data, size_t length, uint8_t* __restrict scratch, size_t scratch_cap) noexcept;

using EihLookupFn = const std::vector<uint8_t>* (*)(void* ctx,
                                                    const std::array<uint8_t, 16>& hash) noexcept;

std::optional<std::pair<std::array<uint8_t, 16>, UdpRawClientPacketView>>
open_udp_client_packet_eih_raw(const Method& method, const uint8_t* server_key,
                               size_t server_key_len, EihLookupFn lookup_fn, void* lookup_ctx,
                               const uint8_t* data, size_t length, uint8_t* __restrict scratch,
                               size_t scratch_cap) noexcept;

std::optional<UdpRawClientPacketView> open_classic_udp_packet_raw(
    const Method& method, const uint8_t* key, size_t key_len, const uint8_t* data, size_t length,
    uint8_t* __restrict scratch, size_t scratch_cap) noexcept;

// Exact byte offset at which a non-empty UDP reply payload begins in the wire frame
// (`choose_padding_len(payload_len) == 0` whenever `payload_len > 0`), allowing the
// downlink reactor to `::recv` straight into its final wire position.
inline size_t udp_server_payload_offset(const Method& method, size_t socks_addr_len) noexcept {
    if (method.is_classic()) {
        return method.salt_size + socks_addr_len;
    }
    if (method.kind == CipherKind::ChaCha20Poly1305) {
        return 24 + 8 + 8 + 1 + 8 + 8 + 2 + socks_addr_len;
    }
    return 16 + 1 + 8 + 8 + 2 + socks_addr_len;
}

// Seals a server UDP reply in place inside `slab` (capacity >= 65536).
// When `payload_in_place` is true and `payload_len > 0`, `payload` must already reside at
// `slab + udp_server_payload_offset(method, socks_addr_len)`. Returns total wire length, or 0.
size_t seal_udp_server_packet_inplace(const Method& method, const uint8_t* user_key,
                                      size_t user_key_len, const XChaChaCipher* xchacha,
                                      uint64_t server_session_id, uint64_t packet_id,
                                      uint64_t timestamp, uint64_t client_session_id,
                                      const uint8_t* socks_addr, size_t socks_addr_len,
                                      const uint8_t* payload, size_t payload_len,
                                      bool payload_in_place, uint8_t* slab,
                                      size_t slab_cap) noexcept;

size_t seal_classic_udp_packet_inplace(const Method& method, const uint8_t* key, size_t key_len,
                                       const uint8_t* socks_addr, size_t socks_addr_len,
                                       const uint8_t* payload, size_t payload_len,
                                       bool payload_in_place, uint8_t* slab,
                                       size_t slab_cap) noexcept;

// ------------------------ Replay Protection Primitives ----------------------

// 2-generation sliding time-window salt filter backed by a SwissTable-style flat
// open-addressing hash table (`1 B` hash tag + `8 B` keyed BLAKE3 fingerprint = `9 B/slot`,
// `2.25 MiB` total at full `2 x 65,536` saturation, `< 6e-17` false-positive rate).
// Performs zero per-packet heap allocations, reuses table slabs across rotations,
// and releases memory back to 0 B when idle for two rotation intervals.
class SaltReplayFilter {
public:
    explicit SaltReplayFilter(
        size_t max_per_gen = 65536,
        std::chrono::seconds rotate_interval = std::chrono::seconds(60))
        : max_per_gen_(max_per_gen > 0 ? max_per_gen : 1),
          rotate_interval_(rotate_interval),
          last_rotate_(std::chrono::steady_clock::now()) {
        fast_random_bytes(seed_.data(), seed_.size());
    }

    void prune_idle(
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
        if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_ * 2) {
            curr_.reset();
            prev_.reset();
            last_rotate_ = now;
        } else if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_) {
            std::swap(prev_, curr_);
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
        } else if (now >= last_rotate_ && (now - last_rotate_) >= rotate_interval_) {
            std::swap(prev_, curr_);
            curr_.clear();
            last_rotate_ = now;
        }

        uint64_t h0 = 0;
        uint64_t fp = 0;
        hash_keyed_salt_128(seed_.data(), data, len, h0, fp);
        const uint8_t htag = FlatSaltTable::tag_of(h0);

        if (prev_.contains(h0, htag, fp) || curr_.contains(h0, htag, fp)) {
            return false;
        }
        if (curr_.size() >= max_per_gen_) {
            std::swap(prev_, curr_);
            curr_.clear();
            last_rotate_ = now;
        }
        return curr_.insert_unique(h0, htag, fp, max_per_gen_);
    }

    bool check_and_insert(
        const std::vector<uint8_t>& salt,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) {
        return check_and_insert(salt.data(), salt.size(), now);
    }

private:
    static constexpr size_t kMaxInlineSalt = 64;

    class FlatSaltTable {
    public:
        FlatSaltTable() noexcept = default;
        ~FlatSaltTable() noexcept { reset(); }

        FlatSaltTable(const FlatSaltTable&) = delete;
        FlatSaltTable& operator=(const FlatSaltTable&) = delete;

        FlatSaltTable(FlatSaltTable&& o) noexcept
            : tags_(o.tags_), fps_(o.fps_), idxs_(o.idxs_), cap_(o.cap_), size_(o.size_) {
            o.tags_ = nullptr;
            o.fps_ = nullptr;
            o.idxs_ = nullptr;
            o.cap_ = 0;
            o.size_ = 0;
        }

        FlatSaltTable& operator=(FlatSaltTable&& o) noexcept {
            if (this != &o) {
                reset();
                tags_ = o.tags_;
                fps_ = o.fps_;
                idxs_ = o.idxs_;
                cap_ = o.cap_;
                size_ = o.size_;
                o.tags_ = nullptr;
                o.fps_ = nullptr;
                o.idxs_ = nullptr;
                o.cap_ = 0;
                o.size_ = 0;
            }
            return *this;
        }

        size_t size() const noexcept { return size_; }

        static uint8_t tag_of(uint64_t h0) noexcept {
            return static_cast<uint8_t>((h0 >> 57) | 0x80u);
        }

        bool contains(uint64_t h0, uint8_t htag, uint64_t fp) const noexcept {
            if (size_ == 0) return false;
            const size_t mask = cap_ - 1;
            size_t idx = static_cast<size_t>(h0) & mask;
            for (;;) {
                const uint8_t t = tags_[idx];
                if (t == 0) return false;
                if (t == htag && fps_[idx] == fp) return true;
                idx = (idx + 1) & mask;
            }
        }

        bool insert_unique(uint64_t h0, uint8_t htag, uint64_t fp, size_t max_per_gen) {
            const size_t full_cap = next_pow2(std::max<size_t>(8, max_per_gen * 2));
            if (cap_ == 0) {
                // Two-tier sizing: small connections/tests allocate <= 2048 slots (~26 KiB);
                // high-rate UDP jumps directly to `full_cap` in one step without multi-MB
                // intermediate allocator fragmentation.
                rehash(std::min<size_t>(2048, full_cap), full_cap);
            } else if ((size_ + 1) * 10 > cap_ * 7) {
                rehash(std::max(cap_ * 2, full_cap), full_cap);
            }
            const size_t mask = cap_ - 1;
            size_t idx = static_cast<size_t>(h0) & mask;
            for (;;) {
                const uint8_t t = tags_[idx];
                if (t == 0) {
                    tags_[idx] = htag;
                    fps_[idx] = fp;
                    if (idxs_ != nullptr) idxs_[idx] = static_cast<uint32_t>(h0);
                    ++size_;
                    return true;
                }
                if (t == htag && fps_[idx] == fp) {
                    return false;
                }
                idx = (idx + 1) & mask;
            }
        }

        void clear() noexcept {
            if (tags_ != nullptr && size_ > 0) {
                std::memset(tags_, 0, cap_);
            }
            size_ = 0;
        }

        void reset() noexcept {
            if (tags_ != nullptr) {
                ::operator delete[](tags_, std::align_val_t{64});
                tags_ = nullptr;
            }
            if (fps_ != nullptr) {
                ::operator delete[](fps_, std::align_val_t{64});
                fps_ = nullptr;
            }
            if (idxs_ != nullptr) {
                ::operator delete[](idxs_, std::align_val_t{64});
                idxs_ = nullptr;
            }
            cap_ = 0;
            size_ = 0;
        }

    private:
        static size_t next_pow2(size_t n) noexcept {
            size_t p = 8;
            while (p < n) p <<= 1;
            return p;
        }

        void rehash(size_t new_cap, size_t full_cap) {
            auto* new_tags = static_cast<uint8_t*>(
                ::operator new[](new_cap, std::align_val_t{64}));
            std::memset(new_tags, 0, new_cap);
            uint64_t* new_fps = nullptr;
            uint32_t* new_idxs = nullptr;
            try {
                new_fps = static_cast<uint64_t*>(
                    ::operator new[](new_cap * sizeof(uint64_t), std::align_val_t{64}));
                // Only the small tier (< full_cap) needs to retain raw 32-bit bucket indices
                // for its single upgrade to `full_cap`, saving 1 MiB at `full_cap`.
                if (new_cap < full_cap) {
                    new_idxs = static_cast<uint32_t*>(
                        ::operator new[](new_cap * sizeof(uint32_t), std::align_val_t{64}));
                }
            } catch (...) {
                ::operator delete[](new_tags, std::align_val_t{64});
                if (new_fps != nullptr) ::operator delete[](new_fps, std::align_val_t{64});
                throw;
            }

            const size_t mask = new_cap - 1;
            for (size_t i = 0; i < cap_; ++i) {
                const uint8_t t = tags_[i];
                if (t == 0) continue;
                const uint32_t h_low = (idxs_ != nullptr) ? idxs_[i] : static_cast<uint32_t>(fps_[i]);
                size_t idx = static_cast<size_t>(h_low) & mask;
                while (new_tags[idx] != 0) idx = (idx + 1) & mask;
                new_tags[idx] = t;
                new_fps[idx] = fps_[i];
                if (new_idxs != nullptr) new_idxs[idx] = h_low;
            }

            reset();
            tags_ = new_tags;
            fps_ = new_fps;
            idxs_ = new_idxs;
            cap_ = new_cap;
        }

        uint8_t* tags_{nullptr};
        uint64_t* fps_{nullptr};
        uint32_t* idxs_{nullptr};
        size_t cap_{0};
        size_t size_{0};
    };

    size_t max_per_gen_;
    std::chrono::seconds rotate_interval_;
    std::chrono::steady_clock::time_point last_rotate_;
    std::array<uint8_t, 16> seed_{};
    FlatSaltTable curr_;
    FlatSaltTable prev_;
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
