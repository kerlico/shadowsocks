# kerlico/shadowsocks

[English](README.md) · [简体中文](README.zh-CN.md)

This [Kerlico](https://github.com/kerlico/kerlico) module provides a Shadowsocks inbound and landing dialer for TCP and UDP. The wire format follows `shadowsocks-rust`. Use `ss` or `shadowsocks` for either family. The `ss2022` alias accepts only SIP022.

- SIP022 (2022 edition) supports `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` and `2022-blake3-chacha20-poly1305`. The AES methods support multi-user EIH with `iPSK:uPSK` and `serverKey`.
- Classic AEAD (SIP004) supports `aes-128-gcm`, `aes-256-gcm` and `chacha20-ietf-poly1305`.
- Both families check for replays. SIP022 also checks timestamps. Authentication failures produce no protocol error message.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with Kerlico checked out at `../kerlico`. To fetch the SDK, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-shadowsocks-server --version
```

## Check the configuration and run

The build produces the protocol library and a single-protocol server that reads the same configuration format as `kerlico-server`. Edit the [example configuration](examples/config.json) first.

Replace `REPLACE_WITH_BASE64_KEY` with a Base64-encoded 16-byte key for `2022-blake3-aes-128-gcm` and `REPLACE_ME` with a classic password. Both example inbounds listen on `0.0.0.0` over TCP. Set `transport` to `udp` on a separate inbound to serve UDP as well.

```bash
./build/kerlico-shadowsocks-server -t -c examples/config.json
./build/kerlico-shadowsocks-server -c examples/config.json
```

## Documentation

- The [protocol design](docs/design.md) covers the wire format, handshake, session lifecycle, data plane and configuration.
- The [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) explains how modules work together.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). The Kerlico SDK provides BLAKE3 (`kerlico-blake3`, Apache-2.0).
