// ss2022 unit tests against the official wire format (shadowsocks-rust
// SIP022): method parsing, subkey derivation, AEAD roundtrip with the 2022
// counter nonce, header start parsing, and request parsing for all three
// address types with padding.

#include "../ss2022.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <ctime>

using namespace kerlico::ss2022;

int main() {
    // Only the two 2022 ciphers parse; everything else is rejected.
    auto m128 = parse_method("2022-blake3-aes-128-gcm");
    auto m256 = parse_method("2022-blake3-aes-256-gcm");
    assert(m128.has_value() && m128->key_size == 16 && m128->salt_size == 16);
    assert(m256.has_value() && m256->key_size == 32 && m256->salt_size == 32);
    assert(!parse_method("aes-256-gcm").has_value());
    assert(!parse_method("2022-blake3-chacha20-poly1305").has_value());

    // Subkey derivation is deterministic, salt- and key-sensitive.
    uint8_t key[32];
    for (size_t i = 0; i < sizeof key; ++i) key[i] = uint8_t(i);
    uint8_t salt_a[32], salt_b[32];
    std::memset(salt_a, 0xaa, sizeof salt_a);
    std::memset(salt_b, 0xbb, sizeof salt_b);
    uint8_t sub_a[32], sub_a2[32], sub_b[32];
    derive_subkey(key, 32, salt_a, 32, sub_a);
    derive_subkey(key, 32, salt_a, 32, sub_a2);
    derive_subkey(key, 32, salt_b, 32, sub_b);
    assert(std::memcmp(sub_a, sub_a2, 32) == 0);
    assert(std::memcmp(sub_a, sub_b, 32) != 0);
    assert(std::memcmp(sub_a, key, 32) != 0);

    // AEAD roundtrip; the 2022 nonce counter must match exactly.
    {
        AeadCipher cipher(sub_a, 32);
        std::vector<uint8_t> message = {1, 2, 3, 4, 5};
        std::vector<uint8_t> sealed, opened;
        assert(cipher.seal(0, message.data(), message.size(), nullptr, 0, sealed));
        assert(sealed.size() == message.size() + 16);
        assert(cipher.open(0, sealed.data(), sealed.size(), nullptr, 0, opened));
        assert(opened == message);

        assert(cipher.seal(7, message.data(), message.size(), nullptr, 0, sealed));
        assert(!cipher.open(0, sealed.data(), sealed.size(), nullptr, 0, opened));
        assert(cipher.open(7, sealed.data(), sealed.size(), nullptr, 0, opened));
        assert(opened == message);

        sealed[0] ^= 1;  // tamper
        assert(!cipher.open(7, sealed.data(), sealed.size(), nullptr, 0, opened));
    }

    // Header start: type 0, big-endian timestamp, next-chunk length.
    {
        std::vector<uint8_t> chunk = {
            0,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x01, 0x00};
        auto header = parse_header_start(chunk);
        assert(header.has_value());
        assert(header->timestamp == 0x0123456789abcdefULL);
        assert(header->length == 0x0100);
        // A server-type byte (1) never appears in a client request.
        chunk[0] = 1;
        assert(!parse_header_start(chunk).has_value());
    }

    // Request chunk: IPv4 target with padding, then initial data.
    {
        std::vector<uint8_t> chunk = {
            0x01, 10, 0, 0, 1,             // 10.0.0.1
            0x01, 0xbb,                    // port 443
            0x00, 0x04,                    // padding_size 4
            9, 9, 9, 9,                    // padding
            'x', 'y'                       // initial data
        };
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "10.0.0.1");
        assert(request->port == 443);
        assert(request->initial_data == std::vector<uint8_t>({'x', 'y'}));
    }

    // Domain target, no padding.
    {
        std::vector<uint8_t> chunk = {0x03, 7,
                                      'e', 'x', 'a', 'm', 'p', 'l', 'e',
                                      0x00, 0x50, 0x00, 0x00};
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "example");
        assert(request->port == 80);
        assert(request->initial_data.empty());
    }

    // IPv6 target.
    {
        std::vector<uint8_t> chunk = {
            0x04,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0x1f, 0x90, 0x00, 0x00};
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "2001:db8:0:0:0:0:0:1");
        assert(request->port == 8080);
    }

    // Padding beyond MAX_PADDING_SIZE is rejected, as are port 0 and
    // truncated chunks.
    {
        std::vector<uint8_t> big_padding = {
            0x01, 10, 0, 0, 1, 0x00, 0x50,
            0x03, 0xc5 /* 965 */, 0, 0};
        assert(!parse_request(big_padding).has_value());

        std::vector<uint8_t> zero_port = {0x01, 10, 0, 0, 1, 0x00, 0x00, 0x00, 0x00};
        assert(!parse_request(zero_port).has_value());

        std::vector<uint8_t> truncated = {0x01, 10, 0};
        assert(!parse_request(truncated).has_value());
    }

    std::printf("ss2022 crypto tests ok\n");
    return 0;
}
