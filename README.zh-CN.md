# kerlico/shadowsocks

[English](README.md) · [简体中文](README.zh-CN.md)

本模块为 [Kerlico](https://github.com/kerlico/kerlico) 提供支持 TCP 和 UDP 的 Shadowsocks 入站和落地拨号器，报文格式与 `shadowsocks-rust` 一致。`ss` 和 `shadowsocks` 支持两类加密方法，`ss2022` 仅接受 SIP022。

- SIP022（2022 版）支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` 和 `2022-blake3-chacha20-poly1305`。AES 方法支持通过 `iPSK:uPSK` 和 `serverKey` 配置多用户 EIH。
- 经典 AEAD（SIP004）支持 `aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`。
- 两类方法都会检查重放，SIP022 还会检查时间戳。认证失败时不会返回协议错误消息。

## 构建和测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录执行以下命令，假设 Kerlico 源码位于 `../kerlico`。如需自动获取 SDK，请使用全新的构建目录并省略 `-DKERLICO_SDK_DIR`。可通过 `-DKERLICO_SDK_REF` 指定分支或标签，默认值为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-shadowsocks-server --version
```

## 检查配置并运行

构建会生成协议库和单协议服务器。服务器使用与 `kerlico-server` 相同的配置格式。请先编辑[示例配置](examples/config.json)。

将 `REPLACE_WITH_BASE64_KEY` 替换为经 Base64 编码的 16 字节 `2022-blake3-aes-128-gcm` 密钥，将 `REPLACE_ME` 替换为经典 AEAD 的密码。示例中的两个入站均在 `0.0.0.0` 上监听 TCP。如需同时提供 UDP 服务，请另设一个入站并将其 `transport` 设为 `udp`。

```bash
./build/kerlico-shadowsocks-server -t -c examples/config.json
./build/kerlico-shadowsocks-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、握手、会话生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)介绍各模块如何协作。

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)。Kerlico SDK 提供 BLAKE3（`kerlico-blake3`，Apache-2.0）。
