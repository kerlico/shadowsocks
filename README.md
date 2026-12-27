# kerlico/shadowsocks

Shadowsocks server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), interoperable with shadowsocks-rust:

- **SIP022 (2022 edition)**: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, over TCP and UDP, with multi-user EIH (`iPSK:uPSK` + `serverKey`).
- **Classic AEAD (SIP004)**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, over TCP and UDP.
- Timestamp-window and salt/nonce replay protection; silent drop on any auth failure.

Server inbound aliases: `ss2022`, `ss`, `shadowsocks`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-shadowsocks-server -t -c examples/config.json   # check a config
./build/kerlico-shadowsocks-server -c examples/config.json
```

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). BLAKE3 (`kerlico-blake3`, Apache-2.0) is provided by the Kerlico SDK.
