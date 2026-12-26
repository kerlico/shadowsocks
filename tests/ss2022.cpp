// ss2022 unit tests against the official wire format (shadowsocks-rust
// SIP022): method parsing (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305),
// subkey & identity subkey derivation, AEAD roundtrip with the official
// 12-byte little-endian counter nonce, key decoding (hex, base64, iPSK:uPSK),
// TCP header/request parsing, and UDP packet codecs (AES-GCM, EIH, XChaCha20).

#include "ss2022.hpp"

#include <openssl/aead.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::ss2022;

int main() {
    // All three SIP022 ciphers and three classic SIP004 AEAD ciphers parse; legacy stream ciphers are rejected.
    auto m128 = parse_method("2022-blake3-aes-128-gcm");
    auto m256 = parse_method("2022-blake3-aes-256-gcm");
    auto mchacha = parse_method("2022-blake3-chacha20-poly1305");
    assert(m128.has_value() && m128->key_size == 16 && m128->salt_size == 16 &&
           m128->kind == CipherKind::Aes128Gcm && m128->supports_eih && !m128->is_classic());
    assert(m256.has_value() && m256->key_size == 32 && m256->salt_size == 32 &&
           m256->kind == CipherKind::Aes256Gcm && m256->supports_eih && !m256->is_classic());
    assert(mchacha.has_value() && mchacha->key_size == 32 && mchacha->salt_size == 32 &&
           mchacha->kind == CipherKind::ChaCha20Poly1305 && !mchacha->supports_eih &&
           !mchacha->is_classic());

    auto c128 = parse_method("aes-128-gcm");
    auto c256 = parse_method("aes-256-gcm");
    auto ccha = parse_method("chacha20-ietf-poly1305");
    auto ccha_alias = parse_method("CHACHA20-POLY1305");
    assert(c128.has_value() && c128->is_classic() && c128->key_size == 16 && c128->salt_size == 16 &&
           c128->kind == CipherKind::Aes128Gcm && !c128->supports_eih);
    assert(c256.has_value() && c256->is_classic() && c256->key_size == 32 && c256->salt_size == 32 &&
           c256->kind == CipherKind::Aes256Gcm && !c256->supports_eih);
    assert(ccha.has_value() && ccha->is_classic() && ccha->key_size == 32 && ccha->salt_size == 32 &&
           ccha->kind == CipherKind::ChaCha20Poly1305 && !ccha->supports_eih);
    assert(ccha_alias.has_value() && ccha_alias->is_classic() &&
           ccha_alias->kind == CipherKind::ChaCha20Poly1305);
    assert(!parse_method("aes-256-cfb").has_value());
    assert(!parse_method("rc4-md5").has_value());
    assert(!parse_method("none").has_value());

    // Classic SS EVP_BytesToKey (MD5) & HKDF-SHA1 ("ss-subkey") + classic UDP roundtrip.
    {
        // MD5("foobar") = 3858f62230ac3c915f300c664312c63f
        // MD5(D1 || "foobar") = 568378529614d22ddb49237d2f60bfdf
        std::vector<uint8_t> k16, k32;
        assert(evp_bytes_to_key("foobar", 16, k16) && k16.size() == 16);
        assert(evp_bytes_to_key("foobar", 32, k32) && k32.size() == 32);
        const uint8_t expect32[32] = {
            0x38, 0x58, 0xf6, 0x22, 0x30, 0xac, 0x3c, 0x91, 0x5f, 0x30, 0x0c, 0x66, 0x43, 0x12,
            0xc6, 0x3f, 0x56, 0x83, 0x78, 0x52, 0x96, 0x14, 0xd2, 0x2d, 0xdb, 0x49, 0x23, 0x7d,
            0x2f, 0x60, 0xbf, 0xdf};
        assert(std::memcmp(k16.data(), expect32, 16) == 0);
        assert(std::memcmp(k32.data(), expect32, 32) == 0);

        uint8_t csub1[32]{}, csub2[32]{};
        const uint8_t csalt[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        assert(derive_classic_subkey(k16.data(), 16, csalt, 16, csub1));
        assert(derive_classic_subkey(k16.data(), 16, csalt, 16, csub2));
        assert(std::memcmp(csub1, csub2, 16) == 0);
        assert(std::memcmp(csub1, k16.data(), 16) != 0);

        for (const Method& cm : {*c128, *c256, *ccha}) {
            std::vector<uint8_t> mkey;
            std::vector<std::vector<uint8_t>> unused_id;
            assert(parse_password_keys(cm, "classic-test-pw!", mkey, unused_id));
            assert(mkey.size() == cm.key_size && unused_id.empty());

            // A split at the IPv4 address boundary must not change the wire bytes.
            AeadCipher cipher(cm.kind, mkey.data(), mkey.size());
            for (size_t n : {7u, 8u, 23u, 16383u}) {
                std::vector<uint8_t> plain(n, 0x53), expected(n + 16), actual(n + 16);
                plain[6] = 1;
                assert(cipher.seal_to(n, plain.data(), n, nullptr, 0, expected.data()));
                assert(cipher.seal_pair_to(n, plain.data(), 7, plain.data() + 7, n - 7,
                                           actual.data()));
                assert(actual == expected);
            }

            const uint8_t msg[] = "classic-ss-udp-ok";
            std::vector<uint8_t> wire, scratch;
            assert(seal_classic_udp_packet(cm, mkey, "example.com", 5353, msg, sizeof(msg) - 1,
                                           wire));
            auto opened = open_classic_udp_packet_view(cm, mkey, wire.data(), wire.size(), scratch);
            assert(opened.has_value());
            assert(opened->host == "example.com" && opened->port == 5353);
            assert(opened->payload_len == sizeof(msg) - 1);
            assert(std::memcmp(opened->payload, msg, opened->payload_len) == 0);

            // Tampered byte must fail AEAD open.
            wire.back() ^= 0x01;
            assert(!open_classic_udp_packet_view(cm, mkey, wire.data(), wire.size(), scratch)
                        .has_value());
        }
    }

    // Subkey derivation is deterministic, salt- and key-sensitive.
    uint8_t key[32];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = uint8_t(i);
    uint8_t salt_a[32], salt_b[32];
    std::memset(salt_a, 0xaa, sizeof(salt_a));
    std::memset(salt_b, 0xbb, sizeof(salt_b));
    uint8_t sub_a[32], sub_a2[32], sub_b[32];
    derive_subkey(key, 32, salt_a, 32, sub_a);
    derive_subkey(key, 32, salt_a, 32, sub_a2);
    derive_subkey(key, 32, salt_b, 32, sub_b);
    assert(std::memcmp(sub_a, sub_a2, 32) == 0);
    assert(std::memcmp(sub_a, sub_b, 32) != 0);
    assert(std::memcmp(sub_a, key, 32) != 0);

    // AEAD roundtrip + verify little-endian counter nonce matches official shadowsocks-rust.
    {
        AeadCipher cipher(CipherKind::ChaCha20Poly1305, sub_a, 32);
        std::vector<uint8_t> message = {1, 2, 3, 4, 5};
        std::vector<uint8_t> sealed, opened;
        assert(cipher.seal(1, message.data(), message.size(), nullptr, 0, sealed));
        assert(sealed.size() == message.size() + 16);
        assert(cipher.open(1, sealed.data(), sealed.size(), nullptr, 0, opened));
        assert(opened == message);

        // Explicitly verify counter=1 uses little-endian nonce [1, 0, ..., 0].
        EVP_AEAD_CTX raw_ctx{};
        assert(EVP_AEAD_CTX_init(&raw_ctx, EVP_aead_chacha20_poly1305(), sub_a, 32, 16, nullptr) ==
               1);
        uint8_t le_nonce[12] = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        uint8_t raw_plain[16]{};
        size_t raw_len = 0;
        assert(EVP_AEAD_CTX_open(&raw_ctx, raw_plain, &raw_len, sizeof(raw_plain), le_nonce, 12,
                                 sealed.data(), sealed.size(), nullptr, 0) == 1);
        EVP_AEAD_CTX_cleanup(&raw_ctx);
        assert(raw_len == message.size());
        assert(std::memcmp(raw_plain, message.data(), raw_len) == 0);

        sealed[0] ^= 1;
        assert(!cipher.open(1, sealed.data(), sealed.size(), nullptr, 0, opened));

        // Zero-allocation `seal_to` / `open_to` (out-of-place, in-place, AAD, and empty payload).
        const uint8_t aad[] = {0xAA, 0xBB, 0xCC};
        uint8_t buf[64]{};
        std::memcpy(buf, message.data(), message.size());
        assert(cipher.seal_to(7, buf, message.size(), aad, sizeof(aad), buf));
        assert(std::memcmp(buf, message.data(), message.size()) != 0);
        uint8_t bad_out[64]{};
        assert(!cipher.open_to(7, buf, message.size() + 16, nullptr, 0, bad_out));
        assert(cipher.open_to(7, buf, message.size() + 16, aad, sizeof(aad), buf));
        assert(std::memcmp(buf, message.data(), message.size()) == 0);

        uint8_t empty_tag[16]{};
        assert(cipher.seal_to(8, nullptr, 0, nullptr, 0, empty_tag));
        assert(cipher.open_to(8, empty_tag, sizeof(empty_tag), nullptr, 0, nullptr));
        empty_tag[15] ^= 0x80;
        assert(!cipher.open_to(8, empty_tag, sizeof(empty_tag), nullptr, 0, nullptr));

        // Cached XChaChaCipher roundtrip (in-place & tamper check).
        XChaChaCipher xchacha(sub_a, 32);
        assert(xchacha.valid());
        uint8_t xnonce[24];
        for (size_t i = 0; i < sizeof(xnonce); ++i) xnonce[i] = static_cast<uint8_t>(i + 1);
        uint8_t xbuf[64]{};
        std::memcpy(xbuf, message.data(), message.size());
        assert(xchacha.seal_to(xnonce, xbuf, message.size(), xbuf));
        assert(xchacha.open_to(xnonce, xbuf, message.size() + 16, xbuf));
        assert(std::memcmp(xbuf, message.data(), message.size()) == 0);
    }

    // Base64 and EIH `iPSK:uPSK` key parsing.
    {
        // 16 bytes 0x00..0x0f in base64 is "AAECAwQFBgcICQoLDA0ODw=="
        std::vector<uint8_t> k16;
        assert(parse_key_material("AAECAwQFBgcICQoLDA0ODw==", 16, k16));
        for (size_t i = 0; i < 16; ++i) assert(k16[i] == i);

        std::vector<uint8_t> ukey;
        std::vector<std::vector<uint8_t>> id_keys;
        assert(parse_password_keys(
            *m128, "AAECAwQFBgcICQoLDA0ODw==:00112233445566778899aabbccddeeff", ukey, id_keys));
        assert(id_keys.size() == 1 && id_keys[0] == k16);
        assert(ukey.size() == 16 && ukey[1] == 0x11);
    }

    // Header start: type 0, big-endian timestamp, next-chunk length.
    {
        std::vector<uint8_t> chunk = {0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
                                      0x00};
        auto header = parse_header_start(chunk);
        assert(header.has_value());
        assert(header->timestamp == 0x0123456789abcdefULL);
        assert(header->length == 0x0100);
        chunk[0] = 1;
        assert(!parse_header_start(chunk).has_value());
    }

    // Request chunk: IPv4, Domain, IPv6, and bounds checks.
    {
        std::vector<uint8_t> chunk = {0x01, 10, 0, 0, 1, 0x01, 0xbb, 0x00, 0x04,
                                      9,    9,  9, 9, 'x', 'y'};
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "10.0.0.1");
        assert(request->port == 443);
        assert(request->initial_data == std::vector<uint8_t>({'x', 'y'}));
    }
    {
        // Non-zero padding with empty initial_data is valid per SIP022 §3.1.2.
        std::vector<uint8_t> chunk = {0x03, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                                      0x00, 0x50, 0x00, 0x02, 0x00, 0x00};
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "example");
        assert(request->port == 80);
        assert(request->initial_data.empty());
    }
    {
        // Zero padding with non-empty initial_data is valid.
        std::vector<uint8_t> chunk = {
            0x04, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0x1f, 0x90, 0x00, 0x00, 'h', 'i'};
        auto request = parse_request(chunk);
        assert(request.has_value());
        assert(request->host == "2001:db8:0:0:0:0:0:1");
        assert(request->port == 8080);
        assert(request->initial_data == std::vector<uint8_t>({'h', 'i'}));
    }
    {
        // SIP022 §3.1.2 / shadowsocks-rust#2184: padding_size == 0 with empty
        // initial payload MUST be rejected.
        std::vector<uint8_t> empty_no_pad = {0x03, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                                             0x00, 0x50, 0x00, 0x00};
        assert(!parse_request(empty_no_pad).has_value());
        std::vector<uint8_t> v4_empty_no_pad = {0x01, 10, 0, 0, 1, 0x00, 0x50, 0x00, 0x00};
        assert(!parse_request(v4_empty_no_pad).has_value());
        // Embedded NUL in ATYP=0x03 domain MUST be rejected.
        std::vector<uint8_t> nul_domain = {0x03, 5, 'a', '\0', 'b', 'c', 'd',
                                           0x00, 0x50, 0x00, 0x01, 0x00};
        assert(!parse_request(nul_domain).has_value());

        std::vector<uint8_t> big_padding = {0x01, 10, 0, 0, 1, 0x00, 0x50, 0x03, 0xc5, 0, 0};
        assert(!parse_request(big_padding).has_value());
        std::vector<uint8_t> zero_port = {0x01, 10, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0, 0};
        assert(!parse_request(zero_port).has_value());
        std::vector<uint8_t> truncated = {0x01, 10, 0};
        assert(!parse_request(truncated).has_value());
    }

    // 2-generation sliding time-window SaltReplayFilter: rotating generation
    // preserves previous generation salts (no mass wipe of recent salts).
    {
        SaltReplayFilter filter(/*max_per_gen=*/3, std::chrono::seconds(60));
        auto t0 = std::chrono::steady_clock::now();
        std::vector<uint8_t> s1 = {1}, s2 = {2}, s3 = {3}, s4 = {4}, s5 = {5}, s6 = {6}, s7 = {7};
        assert(filter.check_and_insert(s1, t0));
        assert(!filter.check_and_insert(s1, t0));  // immediate replay rejected
        assert(filter.check_and_insert(s2, t0));
        assert(filter.check_and_insert(s3, t0));
        // 4th insert rotates gen 1 -> prev; s1..s3 MUST still be rejected!
        assert(filter.check_and_insert(s4, t0));
        assert(!filter.check_and_insert(s1, t0));
        assert(!filter.check_and_insert(s2, t0));
        assert(!filter.check_and_insert(s3, t0));
        assert(!filter.check_and_insert(s4, t0));
        // Time-based rotation at +61s moves gen 2 -> prev; s4 MUST still be rejected!
        auto t1 = t0 + std::chrono::seconds(61);
        assert(filter.check_and_insert(s5, t1));
        assert(!filter.check_and_insert(s4, t1));
        assert(filter.check_and_insert(s6, t1));
        assert(filter.check_and_insert(s7, t1));
        // After +122s from last rotate, both generations are expired.
        auto t2 = t1 + std::chrono::seconds(122);
        assert(filter.check_and_insert(s4, t2));

        // Stress flat open-addressing growth, length disambiguation ({1} vs {1, 0}),
        // 48-byte long salts (> 32B BLAKE3 normalization), and idle memory release.
        SaltReplayFilter bulk_filter(/*max_per_gen=*/2048, std::chrono::seconds(60));
        assert(bulk_filter.check_and_insert(std::vector<uint8_t>{1}, t0));
        assert(bulk_filter.check_and_insert(std::vector<uint8_t>{1, 0}, t0));
        assert(!bulk_filter.check_and_insert(std::vector<uint8_t>{1}, t0));
        assert(!bulk_filter.check_and_insert(std::vector<uint8_t>{1, 0}, t0));

        std::vector<uint8_t> long_salt(48, 0xAB);
        assert(bulk_filter.check_and_insert(long_salt, t0));
        assert(!bulk_filter.check_and_insert(long_salt, t0));
        for (uint32_t i = 0; i < 2045; ++i) {
            uint8_t s16[16]{};
            std::memcpy(s16, &i, sizeof(i));
            s16[15] = 0xEE;
            assert(bulk_filter.check_and_insert(s16, 16, t0));
            assert(!bulk_filter.check_and_insert(s16, 16, t0));
        }
        // Still rejected after capacity rotation into `prev_`.
        assert(!bulk_filter.check_and_insert(long_salt, t0));
        bulk_filter.prune_idle(t0 + std::chrono::seconds(125));
        assert(bulk_filter.check_and_insert(long_salt, t0 + std::chrono::seconds(125)));
    }

    // Cross-check register-resident inline HKDF-SHA1 (`derive_classic_subkey`) against
    // BoringSSL's generic `HKDF(..., EVP_sha1(), ...)` across all key/salt sizes.
    {
        static constexpr uint8_t kInfo[] = "ss-subkey";
        for (size_t ksz : {16u, 32u}) {
            for (size_t ssz : {1u, 16u, 20u, 32u, 48u, 64u}) {
                uint8_t ikm[32]{};
                uint8_t salt[64]{};
                fast_random_bytes(ikm, ksz);
                fast_random_bytes(salt, ssz);
                uint8_t fast_out[32]{};
                uint8_t ref_out[32]{};
                assert(derive_classic_subkey(ikm, ksz, salt, ssz, fast_out));
                assert(HKDF(ref_out, ksz, EVP_sha1(), ikm, ksz, salt, ssz, kInfo,
                            sizeof(kInfo) - 1) == 1);
                assert(std::memcmp(fast_out, ref_out, ksz) == 0);
            }
        }
    }

    // ClassicSaltBloomFilter: capacity-driven 2-generation Ping-Pong Bloom filter
    // (no 60s time-based eviction, retains previous generation across rotation).
    {
        ClassicSaltBloomFilter bloom(/*num_bits=*/4096, /*max_per_gen=*/8);
        auto make_salt = [](uint32_t id) {
            std::vector<uint8_t> s(32, 0);
            s[0] = static_cast<uint8_t>(id & 0xFF);
            s[1] = static_cast<uint8_t>((id >> 8) & 0xFF);
            s[2] = static_cast<uint8_t>((id >> 16) & 0xFF);
            s[3] = 0x5A;
            return s;
        };
        for (uint32_t i = 0; i < 8; ++i) {
            auto s = make_salt(i);
            assert(bloom.check_and_insert(s));
            assert(!bloom.check_and_insert(s));  // immediate replay rejected
        }
        // Trigger rotation gen 1 -> prev; all 8 salts from gen 1 MUST remain rejected!
        for (uint32_t i = 8; i < 16; ++i) {
            assert(bloom.check_and_insert(make_salt(i)));
        }
        for (uint32_t i = 0; i < 16; ++i) {
            assert(!bloom.check_and_insert(make_salt(i)));
        }
        // Second rotation evicts gen 1 (0..7) while keeping gen 2 (8..15).
        assert(bloom.check_and_insert(make_salt(16)));
        for (uint32_t i = 8; i < 17; ++i) {
            assert(!bloom.check_and_insert(make_salt(i)));
        }
        assert(bloom.check_and_insert(make_salt(0)));  // gen 1 now expired
    }

    // DualSessionReplay: tracks last 2 server_session_ids so alternating packets
    // across session rotation cannot reset replay windows.
    {
        DualSessionReplay replay;
        const uint64_t sess_a = 0xAAAAULL;
        const uint64_t sess_b = 0xBBBBULL;
        const uint64_t sess_c = 0xCCCCULL;
        assert(replay.accept(sess_a, 10));
        assert(replay.accept(sess_b, 20));
        // Interleaved packets on both A and B reject duplicates!
        assert(!replay.accept(sess_a, 10));
        assert(!replay.accept(sess_b, 20));
        assert(replay.accept(sess_a, 11));
        assert(replay.accept(sess_b, 21));
        assert(!replay.accept(sess_a, 11));
        assert(!replay.accept(sess_b, 21));
        // Introducing a 3rd session C retains B (most recently installed) and evicts A.
        assert(replay.accept(sess_c, 1));
        assert(!replay.accept(sess_b, 20));
        assert(!replay.accept(sess_c, 1));
    }

    // Preserve the textual spelling used by routing keys, including the
    // longest IPv6 literal and uncompressed groups with leading zeroes.
    for (const char* text : {"0.9.100.255", "255.255.255.255", "0:0:0:0:0:0:0:1",
                             "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}) {
        std::vector<uint8_t> addr;
        assert(encode_socks_address(text, 65535, addr));
        size_t offset = 0;
        std::string decoded;
        uint16_t port = 0;
        assert(decode_socks_address(addr.data(), addr.size(), offset, decoded, port));
        assert(decoded == text && port == 65535 && offset == addr.size());
    }

    // SIP022 UDP wire-format roundtrips (AES-128-GCM + EIH, AES-256-GCM, ChaCha20-Poly1305).
    for (const Method& m : {*m128, *m256, *mchacha}) {
        std::vector<uint8_t> ukey(m.key_size);
        std::vector<uint8_t> skey(m.key_size);
        for (size_t i = 0; i < m.key_size; ++i) {
            ukey[i] = static_cast<uint8_t>(0x10 + i);
            skey[i] = static_cast<uint8_t>(0x80 + i);
        }

        const uint8_t msg[] = {'d', 'n', 's', '-', 'q'};
        std::vector<uint8_t> wire;
        assert(seal_udp_client_packet(m, ukey, {}, 0x1122334455667788ULL, 7, 1700000000ULL,
                                      "dns.example", 53, msg, sizeof(msg), wire));
        auto c_opened = open_udp_client_packet_direct(m, ukey, wire.data(), wire.size());
        assert(c_opened.has_value());
        assert(c_opened->client_session_id == 0x1122334455667788ULL);
        assert(c_opened->packet_id == 7);
        assert(c_opened->host == "dns.example" && c_opened->port == 53);
        assert(c_opened->payload == std::vector<uint8_t>(msg, msg + sizeof(msg)));

        std::vector<uint8_t> scratch;
        auto view = open_udp_client_packet_direct_fast(m, ukey, nullptr, wire.data(), wire.size(),
                                                       scratch);
        assert(view && view->payload.size() == sizeof(msg));
        assert(view->payload.data() == scratch.data() + scratch.size() - sizeof(msg));
        assert(std::memcmp(view->payload.data(), msg, sizeof(msg)) == 0);
        // Rotate a same-sized key and then return to the original schedule.
        assert(!open_udp_client_packet_direct_fast(m, skey, nullptr, wire.data(), wire.size(),
                                                    scratch));
        assert(open_udp_client_packet_direct_fast(m, ukey, nullptr, wire.data(), wire.size(),
                                                   scratch));
        wire.back() ^= 1;
        assert(!open_udp_client_packet_direct_fast(m, ukey, nullptr, wire.data(), wire.size(),
                                                    scratch));
        assert(c_opened->payload == std::vector<uint8_t>(msg, msg + sizeof(msg)));

        if (m.supports_eih) {
            std::array<uint8_t, 16> expected_hash{};
            identity_hash16(ukey.data(), ukey.size(), expected_hash.data());
            std::vector<uint8_t> eih_wire;
            assert(seal_udp_client_packet(m, ukey, {skey}, 0x99ULL, 1, 1700000000ULL,
                                          "1.1.1.1", 53, msg, sizeof(msg), eih_wire));
            auto eih_opened = open_udp_client_packet_eih(
                m, skey,
                [&](const std::array<uint8_t, 16>& h) -> std::optional<std::vector<uint8_t>> {
                    if (h == expected_hash) return ukey;
                    return std::nullopt;
                },
                eih_wire.data(), eih_wire.size());
            assert(eih_opened.has_value());
            assert(eih_opened->second.payload == std::vector<uint8_t>(msg, msg + sizeof(msg)));
        }

        std::vector<uint8_t> srv_wire;
        assert(seal_udp_server_packet(m, ukey, 0xaabbccddULL, 3, 1700000001ULL,
                                      0x1122334455667788ULL, "dns.example", 53, msg, sizeof(msg),
                                      srv_wire));
        auto s_opened = open_udp_server_packet(m, ukey, srv_wire.data(), srv_wire.size());
        assert(s_opened.has_value());
        assert(s_opened->server_session_id == 0xaabbccddULL);
        assert(s_opened->client_session_id == 0x1122334455667788ULL);
        assert(s_opened->packet_id == 3);
        assert(s_opened->payload == std::vector<uint8_t>(msg, msg + sizeof(msg)));
    }

    std::printf("ss2022 crypto tests ok\n");
    return 0;
}
