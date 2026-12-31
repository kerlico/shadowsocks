# Shadowsocks 设计

[English](../design.md) · [简体中文](design.md)

`kerlico/shadowsocks` 中的 `shadowsocks` 模块实现 TCP 和 UDP 入站与落地拨号器。路由和落地选择见 [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)。

## 1. 支持范围

| 类别 | 加密方法 |
|---|---|
| SIP022（2022 版） | `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` |
| 经典 AEAD（SIP004） | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` |

入站和 `make_ss2022_landing` 使用 `ss` 或 `shadowsocks` 时，两类方法均可在 TCP 或 UDP 上使用。两种角色使用 `ss2022` 时都会在启动阶段拒绝经典方法。方法名不区分大小写，`chacha20-poly1305` 是 `chacha20-ietf-poly1305` 的别名。仅 SIP022 的 AES 方法支持通过 `iPSK:uPSK` 和 `serverKey` 配置多用户可扩展身份头（EIH）。

不支持 `rc4-md5`、`aes-256-cfb` 等流密码、`ssr` 或旧版 `table` 模式。

## 2. 互操作性

参考实现为 `shadowsocks-rust`（SIP022 / SIP004）。本地测试直接验证报文格式，不绑定特定的 Rust 版本。`tests/ss2022.cpp` 验证密钥解码（`hex`、`base64`、`iPSK:uPSK`）、BLAKE3、12 字节小端计数器 nonce 和 TCP/UDP 编解码，并用 BoringSSL `HKDF(..., EVP_sha1(), ...)` 核对内联 `HKDF-SHA1` 子密钥派生。`tests/inbound.cpp` 和 `tests/landing.cpp` 用按协议构造报文的客户端测试入站和落地，覆盖单跳、双跳、嗅探和背压传输。

## 3. 架构

```mermaid
flowchart TB
    MOD["module.cpp"] --> IN["Ss2022Inbound<br/>inbound.cpp"]
    MOD --> LAND["落地拨号器<br/>landing.cpp"]
    IN --> POOL["HandshakeWorkerPool"]
    POOL --> TCP["TCP 握手<br/>tcp_inbound.cpp"]
    IN --> UDP["UDP 会话<br/>inbound.cpp"]
    UDP -->|"新目标"| POOL
    TCP & UDP --> KEYS["AccountSnapshot<br/>ss_accounts.hpp"]
    TCP & UDP --> REAC["SsRelayReactor<br/>ss_io.hpp"]
    TCP & UDP --> OUT["kerlico-outbound"]
    OUT --> LAND
    LAND & KEYS --> CRYPT["AEAD 与密钥处理<br/>ss2022.cpp"]
    CRYPT --> B3["kerlico-blake3"]
```

`Ss2022Inbound` 使用带版本号的 `AccountSnapshot` 认证 TCP 流和 UDP 数据报，再将通过验证的流交给 `Outbound::dispatch_node`。若 `Outbound` 选择原生套接字出口，`SsRelayReactor` 接管描述符，无需为每条连接或每个目标单独创建线程。若 `Outbound` 选择落地出口，阻塞式流实现会合并多个分块后写入。

| 文件 | 职责 |
|---|---|
| `src/ss2022.cpp/.hpp` | 定义加密方法，用 BLAKE3 或基于 `SHA1_Transform` 的内联 `HKDF-SHA1` 派生子密钥，实现 `16 KiB` SIMD ChaCha20 伪随机数池、`AeadCipher` / `XChaChaCipher`、零分配 UDP 原始报文编解码和双代扁平表 `SaltReplayFilter`（`kerlico::ss2022`） |
| `src/inbound.cpp/.hpp` | 管理 `Ss2022Inbound` 监听器和工作线程的生命周期、用户更新、UDP 会话和重放表，实现 `Ss2022UdpTargetStream` |
| `src/tcp_inbound.cpp` | 处理 TCP 握手和重放检查，实现 `Ss2022Stream` 并将连接移交原生中继 |
| `src/landing.cpp` | 实现 `make_ss2022_landing` 和 TCP、UDP 客户端流 |
| `src/ss_accounts.hpp` | TCP 工作线程和 UDP 接收器共享的不可变 `AccountSnapshot` |
| `src/handshake_pool.hpp` | 管理 `HandshakeWorkerPool` 任务接收、额外工作线程和关闭流程 |
| `src/ss_stream_io.hpp` | 两种 TCP 角色共用的帧大小限制和 `WireRxBuffer`，包括短读后尚未消费的明文 |
| `src/ss_socket.hpp` | 共享的套接字设置、地址转换、时钟和阻塞写入操作 |
| `src/ss_udp_peer.hpp` | 支持原子更新 IPv4 的 `CompactPeerAddr` 和内联存储目标的 `UdpTargetWireKey` |
| `src/ss_udp_batch.hpp` | `UdpReceiveBatch` 管理接收缓冲区与对端地址。报文处理函数只能在回调期间使用它们。 |
| `src/ss_poller.hpp` | `SsRelayPoller` 将 `kqueue` 和 `epoll` 事件转换为分片令牌 |
| `src/ss_io.hpp` | 四分片 `SsRelayReactor`、`FastTrafficCounters` 及接管 TCP 或 UDP 后的描述符所有权管理（`kerlico::ss_detail`） |
| `src/module.cpp` | `kerlico::modules::shadowsocks()` 解析入站与落地 JSON 配置 |

## 4. 报文格式

TCP 每个方向以 `16` 或 `32` 字节随机盐开头。经典模式首块加密目标 `SOCKS5_ADDR` 和可选初始载荷。SIP022 先加密定长头部（`type`、8 字节大端 Unix 时间戳、下一块长度，服务端应答还含请求盐），再加密变长正文。请求正文依次包含 `SOCKS5_ADDR`、2 字节大端填充长度、零填充和初始载荷。后续分块先传输加密的 2 字节大端长度和 `16 B` 标签，再传输加密的载荷和 `16 B` 标签。经典 AEAD 每块最多 `16,383 B`（`0x3FFF`），SIP022 每块最多 `65,535 B`（`0xFFFF`）。

| UDP 方法 | 数据报 |
|---|---|
| 经典 AEAD | 随机盐（`16` 或 `32 B`），随后为 `AEAD(nonce=0, SOCKS5_ADDR \|\| payload)` |
| SIP022 AES | AES-ECB 加密的 16 字节 `(session_id, packet_id)` 头部、可选的 16 字节 EIH 块，随后为 `AEAD(nonce=header[4..16), body)` |
| SIP022 ChaCha | 24 字节随机 nonce，随后为 `XChaCha20-Poly1305(nonce, session_id \|\| packet_id \|\| body)` |

SIP022 UDP 正文依次包含套接字类型（`0` 为客户端，`1` 为服务端）、8 字节时间戳、仅在服务端应答中出现的 8 字节 `client_session_id`、2 字节填充长度、填充、`SOCKS5_ADDR` 和载荷。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant I as Ss2022Inbound
    participant O as Outbound
    participant R as SsRelayReactor
    participant T as 目标
    C->>I: 盐值和首个分块
    I->>I: 派生子密钥，检查时间戳和重放
    alt 校验通过
        I->>O: dispatch_node(Handoff)
        O->>T: 建立原生套接字连接
        O->>R: try_adopt_native_tcp_fd(client_fd, target_fd)
        R->>T: 写出初始明文
        loop 按就绪事件处理分块
            C->>R: AEAD(len) + AEAD(payload)
            R->>T: writev 写出原地解密的明文片段
            T-->>R: 用 readv / recv 读至预留头部之后
            R-->>C: 原地加密的分块
        end
    else 经典 AEAD 认证失败
        I->>I: 静默丢弃数据，直至 EOF 或超时
    else SIP022 认证、时间戳或重放检查失败
        I-->>C: 用 SO_LINGER(0) 触发 RST 关闭
    end
```

`HandshakeWorkerPool` 最多保留 24 个常驻 `CompactThread` 工作线程，超出后启动分离线程。两者均申请 1 MiB 栈。`SsRelayReactor` 接管套接字对后，握手工作线程即可处理其他任务。启动失败时，只有已启动的常驻线程能接手任务。并发预留的线程名额不能接收任务。首个关闭调用方等待常驻线程退出、分离线程释放任务捕获的资源，其他调用方等待同一个完成信号。

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> AdoptedRelay : SsRelayReactor 接管原生出口
    Handshake --> StreamRelay : 落地出口使用阻塞流
    Handshake --> SilentDrain : 经典 AEAD 认证或重放检查失败
    Handshake --> Aborted : SIP022 认证、时间戳或重放检查失败
    SilentDrain --> [*] : 对端 EOF 或超时
    Aborted --> [*]
    AdoptedRelay --> [*] : 双向 EOF 且缓冲区排空、出错或空闲 300s
    StreamRelay --> [*] : 连接关闭
```

SDK 设置 300 s 双向中继空闲超时（`kRelayIdleTimeoutSec`）。TCP 等到出站环形缓冲区排空后才半关闭（`SHUT_WR`）。UDP 会话还可能在轮换会话表时过期。

## 6. 数据面

```mermaid
flowchart LR
    subgraph UP["接管后的 TCP 上行"]
        CRX["recv(client_fd) 读入 wire_rx"] --> UOPEN["原地解密最多 32 帧<br/>（in == out）"]
        UOPEN --> WV["一次 writev(target_fd, iov)"]
        WV -->|"EAGAIN 后剩余数据"| URING["按需分配 ContiguousByteRing<br/>高低水位 256 KiB / 64 KiB"]
    end
    subgraph DOWN["接管后的 TCP 下行"]
        TRV["SIP022 预留头部后 recv(65535)<br/>经典模式用 4 槽 readv(16383)<br/>各槽预留 18B/16B"] --> DSEAL["原地加密头部和载荷<br/>（in == out）"]
        DSEAL --> CSND["一次 send(client_fd)"]
    end
```

接管 TCP 后，快速路径原地处理载荷。部分写入可能在环形缓冲区留下未发送的尾部。

- 在**下行**方向，SIP022 在 `18 B` 长度头或初始响应头预留区之后直接读取最多 `65,535 B`，原地加密后调用一次 `::send`，避免产生 `65,535 + 1 B` 的尾部分块。经典 AEAD 用一次 `::readv` 向 4 个槽各读入最多 `16,383 B`（合计不超过 `65,532 B`），为每槽预留 `18 B` 长度头和 `16 B` 载荷标签。原地加密后，已填充的槽构成连续报文，只需一次 `::send`。
- 在**上行**方向，`wire_rx` 每次最多接收 `128 KiB` 的 SIP022 数据或 `64 KiB` 的经典 AEAD 数据，一次原地解密最多 32 个连续帧。相邻片段合并到 `struct iovec iov[32]`，通过 `::writev` 写出后才整理尾部的不完整帧。未接管的 `Ss2022Stream` 和 `Ss2022TcpLandingStream` 先将多个加密块放入 `128 KiB` 的 `AlignedRawBuf`，再调用 `write_all`。

```mermaid
flowchart LR
    URX["UDP 批量接收<br/>(Linux recvmmsg 64 / BSD recvfrom 64)"] --> UDEC["在临时缓冲区解密<br/>直接查看报文中的 SOCKS5_ADDR"]
    UDEC --> MRU["2 项 MRU 会话缓存<br/>UdpTargetWireKey 内联 22 B"]
    MRU --> USND["直接调用非阻塞 send(target_fd)"]
    DRX["事件循环在 udp_server_payload_offset<br/>处调用 recv(target_fd)"] --> DENC["预编码 SOCKS5_ADDR<br/>原地执行 AEAD 加密"]
    DENC --> USENDTO["原子读取 CompactPeerAddr<br/>调用 sendto(udp_fd)"]
```

`serve_udp` 每次轮询唤醒最多接收 `4 × 64` 个数据报。Linux 使用 `recvmmsg`，macOS/BSD 使用 `recvfrom(..., MSG_DONTWAIT)`。每批共用 `steady_clock` 和 Unix 时间戳。原子版本计数器让接收器复用 `AccountSnapshot`，无需逐包锁定 `accounts_mutex_`。验证后通过两项 MRU 缓存和后端 `FlatHashMap` 查找会话及目标。目标键 `UdpTargetWireKey` 直接保存原始 `SOCKS5_ADDR`，最多内联 `22 B`，无需逐包格式化字符串。

`Outbound::dial_native` 将 `target_fd` 交给 `Ss2022UdpTargetStream::try_adopt_native_udp_fd` 后，`serve_udp` 直接用非阻塞 `::send(target_fd)` 发送上行数据报，遇到 `EMSGSIZE` 时保留关联。`SsRelayReactor` 直接在 `udp_server_payload_offset` 处接收下行应答，在前方写入缓存的 `SOCKS5_ADDR`，原地加密后发往 `CompactPeerAddr` 保存的可漫游客户端端点。IPv4 地址更新无锁。使用 `kqueue` 时，若只排队了一个数据报，接收器会根据 `EVFILT_READ` 的 `ev.data` 字节数省去最后一次返回 `EAGAIN` 的 `recv`。

密码运算和重放检查避免逐包系统调用和树节点分配。随机盐、24 字节 `XChaCha20` nonce 和填充长度取自线程私有的 `16 KiB` SIMD `CRYPTO_chacha_20` 池，每输出 `256 KiB` 就用 `RAND_bytes` 重新播种。经典模式的 `derive_classic_subkey` 直接用 BoringSSL `SHA1_Transform` 在寄存器中执行 `HKDF-SHA1`，复用 `PRK` 的 `ipad`/`opad` 中间状态。`SaltReplayFilter` 使用双代开放寻址扁平表。每槽的 `1 B` 哈希标签和 `8 B` 带密钥的单块 BLAKE3 指纹合计 `9 B/slot`。分配规模分两级（`2,048 → 131,072` 槽）。两代满载（`2 × 65,536` 项）时，标签和指纹共占 `2.25 MiB`。

关闭时，`~Ss2022Inbound()` 通知 `StopPipe`，等待接入和 UDP 线程退出，再等待握手任务及 `HandshakeWorkerPool` 结束。它调用 `close_owner_sync(this)` 同步四个 `SsRelayReactor` 分片，在关闭 `udp_fd` 前释放所有已接管的 TCP 和 UDP 描述符，最后释放对 `SsRelayReactor` 的引用。

## 7. 配置

[模块入口](../../src/module.cpp)读取下列设置。SDK 优先读取节点顶层的 `users` 数组，其后依次为 `settings.users`、`settings.clients` 和 `settings.peers`。

| 入站键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `method` | 字符串 | 必填 | 使用第 1 节列出的方法。 |
| `transport` | 字符串 | `"tcp"` | 别名为 `network`。仅 `udp` 和 `UDP` 选择 UDP。每个入站只监听一种传输协议。 |
| `serverKey` | 字符串 | `""` | 别名为 `password`。若存在节点顶层用户列表或已配置账户，该值为服务端密钥。若两者均无，该值作为单个账户的密码，邮箱为 `tag@protocol`。 |
| `users` | 对象数组 | `[]` | 别名为 `clients` 或 `peers`。可动态增删账户。 |
| 账户 `email` | 字符串 | `""` | 应使用不同的邮箱。为已有邮箱添加密钥会替换原记录。 |
| 账户 `password` | 字符串 | 账户生效必填 | 别名为 `pass` 或 `key`。动态添加时接受 `password` 或 `key`。 |

| 落地键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `method` | 字符串 | 必填 | 方法和协议限制同入站。 |
| `password` | 字符串 | 必填 | 别名为 `key`。填写远端账户凭据。 |

经典 AEAD 使用 UTF-8 密码。SIP022 用 Base64 或十六进制编码原始密钥。AES-128 要求 16 字节，AES-256 和 ChaCha20 要求 32 字节。AES EIH 需配置服务端身份密钥（`iPSK`）和用户密钥（`uPSK`）。落地使用 `iPSK:uPSK`。未设置服务端密钥时，使用配置链中的第一个身份密钥。

## 8. 安全注意事项

- SIP022 TCP 使用 `±30 s`（共 `60 s`）的时间戳窗口和双代滑动盐表（每代 `65 s`）。经典 TCP 使用按容量轮换的双代交替布隆过滤器，每代容纳 `131,072` 个盐值。SIP022 UDP 每个会话用 64 包滑动位图窗口，客户端落地使用 `DualSessionReplay`。后端双代重放表每代 `65 s`，独立于每 `30 s` 的 UDP 空闲会话清理。经典 UDP 使用独立的双代带密钥扁平盐表，每代 `65 s`。
- 仅当 AEAD 认证和重放检查都通过后，才更新客户端应答地址（`CompactPeerAddr`），防止伪造源地址的重放包劫持活动会话。UDP 会话被淘汰或关闭后，立即中止目标流并清理已接管的 `UdpFlow` 描述符。
- SIP022 多用户模式（`2022-blake3-aes-128-gcm` 和 `2022-blake3-aes-256-gcm` 配有身份密钥或多个账户）要求 TCP 和 UDP 均使用经 `iPSK` 认证的 EIH，不会退回到 `O(N)` 的无 EIH `uPSK` 遍历。
- 经典 TCP 认证或重放检查失败时，静默读取并丢弃数据直至对端 EOF 或超时。SIP022 TCP 失败时统一用 `SO_LINGER(0)` 触发 RST。为防范反射，服务端和客户端流均拒绝 `reply_salt == request_salt`。
- `ss2022` 节点启动时拒绝经典方法，不会降级。
- 日志、API 和错误消息中不得出现密码、密钥及 `serverKey`。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `ss2022` | 方法解析、BLAKE3、用 BoringSSL `HKDF` 核对内联 `HKDF-SHA1`、AEAD 小端计数器 nonce、密钥解码（`hex` / `base64` / `iPSK:uPSK`）、TCP 头和请求验证、扁平 `SaltReplayFilter` 按容量与时间轮换以及空闲释放、`ClassicSaltBloomFilter`、`DualSessionReplay` 和 UDP 编解码 |
| `ss2022_inbound` | 检查 UDP 接收缓冲区复用，再用遵循 SIP022 报文格式的客户端验证回显中继、过期时间戳和错误密钥拒绝 |
| `ss2022_landing` | 全部六种方法的入站与落地互通、IPv6、多落地故障切换、双跳 TCP 和 UDP 串联，以及运行时 `remove_user` |
| `ss2022_landing` | TCP 半关闭期间的部分读取、经典模式首包合并，以及服务端先发欢迎消息时的回退 |
| `ss2022_landing` | TCP 和 UDP 重放隔离、反射拒绝、多用户 EIH，以及拒绝伪造或缺失的 EIH |
| `ss2022_landing` | SIP022 UDP 应答地址保护、会话淘汰后保留重放记录、`UdpFlow` 清理，以及处理 `8 KiB` 数据报和超大发送触发 `EMSGSIZE` 后继续接收数据 |
| `ss2022_landing` | 原生事件循环接管、HTTP `Host` 嗅探、精确的 `Stats` 计数和慢对端下的 `2 MiB` 背压 |
| `ss2022_shutdown` | `HandshakeWorkerPool` 并发启动失败、由已启动线程接手任务、并发分发和关闭、多个未完成握手、TCP 与 UDP 关闭、监听及工作线程启动失败、描述符无泄漏 |

## 10. 性能

测试在独立的服务器子进程中进行，仅包含 `Ss2022Inbound`、`Outbound` 和 `Stats`，不计客户端和源站驱动线程。环境为 macOS 26.5.1 arm64、AppleClang 21、`-O3`，4 条并发流，每轮测量 `3.0 s`。以 `4a33878`（SDK `2630104`）为基线，按 `Base -> Cand -> Cand -> Base`（基线、候选、候选、基线，即 ABBA）的顺序测量。表中倍数均为基线与候选的比值。

| 场景（4 条流、3.0 s ABBA 均值） | 基线 `4a33878` | 候选版本 | 变化 |
|---|---|---|---|
| `2022-blake3-aes-128-gcm` TCP 上行 (`1 Gbit/s`, `1 KiB` 写入) | `40.51%` CPU (`3.24 ns/B`), `478,244` 次系统调用 | `24.85%` CPU (`1.98 ns/B`), `303,150` 次系统调用 | `-38.7%` CPU, `-36.6%` 系统调用 |
| `2022-blake3-aes-128-gcm` TCP 下行 (`1 Gbit/s`, `32 KiB`) | `18.23%` CPU (`1.46 ns/B`), `1,976 KiB` 物理内存 | `16.70%` CPU (`1.33 ns/B`), `1,696 KiB` 物理内存 | `-8.6%` CPU |
| `aes-128-gcm` 经典 TCP 下行 (`1 Gbit/s`, `32 KiB`) | `24.17%` CPU (`1.94 ns/B`), `45,981` 次系统调用 | `20.65%` CPU (`1.66 ns/B`), `34,478` 次系统调用 | `-14.5%` CPU, `-25.0%` 系统调用 |
| `2022-blake3-aes-128-gcm` UDP 上行 (`500 Mbit/s`, `1,000 B`) | `40.98%` CPU (`7.12%` 用户态, `6.56 ns/B`), `137,195` 次上下文切换 | `23.52%` CPU (`3.42%` 用户态, `3.76 ns/B`), `39,500` 次上下文切换 | `-42.7%` CPU, `3.47x`（上下文切换次数比） |
| `2022-blake3-chacha20-poly1305` UDP 上行 (`500 Mbit/s`, `1,000 B`) | `54.48%` CPU (`13.00%` 用户态, `8.71 ns/B`), `184,162` 次上下文切换 | `32.45%` CPU (`8.62%` 用户态, `5.19 ns/B`), `60,385` 次上下文切换 | `-40.4%` CPU, `3.05x`（上下文切换次数比） |
| `2022-blake3-aes-128-gcm` EIH UDP 上行 (`500 Mbit/s`, `1,000 B`) | `45.47%` CPU (`7.91%` 用户态, `7.28 ns/B`), `151,860` 次上下文切换 | `30.59%` CPU (`4.17%` 用户态, `4.90 ns/B`), `66,643` 次上下文切换 | `-32.6%` CPU, `2.28x`（上下文切换次数比） |
| `aes-128-gcm` 经典 UDP 上行 (`500 Mbit/s`, `1,000 B`) | `69.84%` CPU (`20.69%` 用户态, `11.18 ns/B`), `13,960 KiB` 物理内存 | `36.97%` CPU (`7.39%` 用户态, `5.92 ns/B`), `3,808 KiB` 物理内存 | `-47.0%` CPU (`2.80x`（用户态 CPU 比）), `3.67x`（内存比） |
| `chacha20-ietf-poly1305` 经典 UDP 上行 (`500 Mbit/s`, `1,000 B`) | `68.56%` CPU (`23.51%` 用户态, `10.97 ns/B`), `13,896 KiB` 物理内存 | `35.29%` CPU (`11.54%` 用户态, `5.64 ns/B`), `3,816 KiB` 物理内存 | `-48.5%` CPU (`2.04x`（用户态 CPU 比）), `3.64x`（内存比） |
| `aes-128-gcm` 经典 UDP 下行 (`500 Mbit/s`, `1,000 B`) | `44.02%` CPU (`7.04 ns/B`), `563,323` 次系统调用 | `41.87%` CPU (`6.70 ns/B`), `476,823` 次系统调用 | `-4.9%` CPU, `-15.4%` 系统调用, `0` 个独立目标线程 |
| `2022-blake3-aes-128-gcm` UDP 下行 (`500 Mbit/s`, `1,000 B`) | `38.56%` CPU (`6.17 ns/B`), `1,424 KiB` 物理内存 | `36.90%` CPU (`5.90 ns/B`), `1,272 KiB` 物理内存 | `-4.3%` CPU, `0` 个独立目标线程 |

在 `2022-blake3-aes-128-gcm` TCP 上行以 `1 Gbit/s`、每次 `32 KiB` 写入时，从基线到候选版本，每字节 CPU 时间为 `1.65 → 1.73 ns/B`（CPU 占用为 `20.61% → 21.63%`）。大块阻塞读取每块只需一次系统调用。接管后的事件循环每块额外执行一次 `kevent` 就绪检查，每条连接的专用线程数为 `0`。跨协议比较见[优化指南第 7.6 节](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md#76-本地协议测量)。
