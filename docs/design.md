# Shadowsocks Design

[English](design.md) · [简体中文](zh/design.md)

The `shadowsocks` module in `kerlico/shadowsocks` implements a TCP and UDP inbound and landing dialer. See the [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) for routing and landing selection.

## 1. Scope

| Group | Methods |
|---|---|
| SIP022 (2022 edition) | `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` |
| Classic AEAD (SIP004) | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` |

The inbound and `make_ss2022_landing` both accept `ss` and `shadowsocks` for either family over TCP or UDP. Both reject classic methods at startup under `ss2022`. Method names are case-insensitive. `chacha20-poly1305` aliases `chacha20-ietf-poly1305`. Only SIP022 AES methods support multi-user Extensible Identity Headers (EIH) with `iPSK:uPSK` and `serverKey`.

The module excludes stream ciphers such as `rc4-md5` and `aes-256-cfb`, `ssr` and legacy `table` mode.

## 2. Interoperability

The reference is `shadowsocks-rust` (SIP022 / SIP004). The local tests exercise the wire formats without pinning a Rust release. `tests/ss2022.cpp` verifies key decoding (`hex`, `base64`, `iPSK:uPSK`), BLAKE3 and inline `HKDF-SHA1` subkey derivation against BoringSSL `HKDF(..., EVP_sha1(), ...)`, the 12-byte little-endian counter nonce, and the TCP/UDP packet codecs. `tests/inbound.cpp` and `tests/landing.cpp` run wire-format clients against the inbound and landing implementations across single-hop, two-hop, sniffed, and backpressured transfers.

## 3. Architecture

```mermaid
flowchart TB
    MOD["module.cpp"] --> IN["Ss2022Inbound<br/>inbound.cpp"]
    MOD --> LAND["Landing dialer<br/>landing.cpp"]
    IN --> POOL["HandshakeWorkerPool"]
    POOL --> TCP["TCP handshake<br/>tcp_inbound.cpp"]
    IN --> UDP["UDP sessions<br/>inbound.cpp"]
    UDP -->|"New target"| POOL
    TCP & UDP --> KEYS["AccountSnapshot<br/>ss_accounts.hpp"]
    TCP & UDP --> REAC["SsRelayReactor<br/>ss_io.hpp"]
    TCP & UDP --> OUT["kerlico-outbound"]
    OUT --> LAND
    LAND & KEYS --> CRYPT["AEAD and key handling<br/>ss2022.cpp"]
    CRYPT --> B3["kerlico-blake3"]
```

`Ss2022Inbound` authenticates incoming TCP streams and UDP datagrams against an epoch-versioned `AccountSnapshot` and hands validated flows to `Outbound::dispatch_node`. When `Outbound` selects a native socket exit, `SsRelayReactor` adopts the descriptors and relays traffic without per-connection or per-target threads. When `Outbound` selects a landing exit, the blocking stream implementation relays records with multi-chunk write coalescing.

| File | Role |
|---|---|
| `src/ss2022.cpp/.hpp` | cipher definitions, BLAKE3 and inline `SHA1_Transform` `HKDF-SHA1` subkey derivation, `16 KiB` SIMD ChaCha20 CSPRNG pool, `AeadCipher` / `XChaChaCipher`, raw zero-allocation UDP codecs, and two-generation flat `SaltReplayFilter` (`kerlico::ss2022`) |
| `src/inbound.cpp/.hpp` | `Ss2022Inbound` listeners and worker lifetime, user updates, UDP session and replay tables, `Ss2022UdpTargetStream` |
| `src/tcp_inbound.cpp` | TCP handshake, replay checks, `Ss2022Stream` and transfer to the native relay |
| `src/landing.cpp` | `make_ss2022_landing` and TCP and UDP client streams |
| `src/ss_accounts.hpp` | Immutable `AccountSnapshot` shared by TCP workers and the UDP receiver |
| `src/handshake_pool.hpp` | `HandshakeWorkerPool` task acceptance, overflow workers and shutdown |
| `src/ss_stream_io.hpp` | Frame limits and `WireRxBuffer` for both TCP roles, including unread plaintext after a short read |
| `src/ss_socket.hpp` | Shared socket setup, address conversion, clocks and blocking writes |
| `src/ss_udp_peer.hpp` | `CompactPeerAddr` with atomic IPv4 updates and `UdpTargetWireKey` with inline target storage |
| `src/ss_udp_batch.hpp` | `UdpReceiveBatch` owns receive buffers and peer addresses. Packet handlers borrow them for one callback. |
| `src/ss_poller.hpp` | `SsRelayPoller` adapts `kqueue` and `epoll` events to shard tokens. |
| `src/ss_io.hpp` | Four-shard `SsRelayReactor`, `FastTrafficCounters` and descriptor ownership after TCP or UDP adoption (`kerlico::ss_detail`) |
| `src/module.cpp` | `kerlico::modules::shadowsocks()` parses JSON for inbounds and landings |

## 4. Wire format

Each TCP direction begins with a random salt (`16` or `32` bytes). The classic first chunk encrypts the target `SOCKS5_ADDR` and optional initial payload. SIP022 encrypts a fixed-length header (`type`, 8-byte big-endian Unix timestamp, next-chunk length, plus the request salt in server responses) followed by a variable-length body (`SOCKS5_ADDR`, 2-byte big-endian padding length, zero padding, and initial payload on requests). Subsequent chunks carry an encrypted 2-byte big-endian length (+ `16 B` tag) followed by the encrypted payload (+ `16 B` tag). The maximum chunk payload is `16,383 B` (`0x3FFF`) for classic AEAD and `65,535 B` (`0xFFFF`) for SIP022.

| UDP method | Datagram |
|---|---|
| Classic | Random salt (`16` or `32 B`), then `AEAD(nonce=0, SOCKS5_ADDR \|\| payload)` |
| SIP022 AES | AES-ECB encrypted 16-byte `(session_id, packet_id)` header, optional 16-byte EIH blocks, then `AEAD(nonce=header[4..16), body)` |
| SIP022 ChaCha | 24-byte random nonce, then `XChaCha20-Poly1305(nonce, session_id \|\| packet_id \|\| body)` |

The SIP022 UDP body carries the socket type (`0` client, `1` server), 8-byte timestamp, 8-byte `client_session_id` in server replies, 2-byte padding length, padding, `SOCKS5_ADDR`, and payload.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as Ss2022Inbound
    participant O as Outbound
    participant R as SsRelayReactor
    participant T as target
    C->>I: salt + first chunk
    I->>I: derive subkey, check timestamp / replay
    alt valid
        I->>O: dispatch_node(Handoff)
        O->>T: dial native socket
        O->>R: try_adopt_native_tcp_fd(client_fd, target_fd)
        R->>T: flush initial plaintext
        loop event-driven chunks
            C->>R: AEAD(len) + AEAD(payload)
            R->>T: writev(in-place plaintext slices)
            T-->>R: readv / recv behind header gaps
            R-->>C: in-place sealed chunks
        end
    else classic auth failure
        I->>I: silent drain until EOF or deadline
    else SIP022 auth / timestamp / replay failure
        I-->>C: SO_LINGER(0) RST close
    end
```

`HandshakeWorkerPool` keeps up to 24 warm `CompactThread` workers and starts detached workers for overflow. Both request 1 MiB stacks. Adoption by `SsRelayReactor` releases the handshake worker for other work. A failed launch can queue its task only when a warm worker has already started. Concurrent reservations alone cannot accept work. The first shutdown caller joins the warm workers and waits for overflow tasks to release their captures. Other callers wait for the same completion signal.

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> AdoptedRelay : native exit adopted by SsRelayReactor
    Handshake --> StreamRelay : landing exit (blocking stream)
    Handshake --> SilentDrain : classic auth or replay failure
    Handshake --> Aborted : SIP022 auth, timestamp, or replay failure
    SilentDrain --> [*] : peer EOF or deadline
    Aborted --> [*]
    AdoptedRelay --> [*] : both directions EOF + rings drained, error, or 300s idle
    StreamRelay --> [*] : connection closes
```

The SDK sets a 300 s bidirectional relay idle timeout (`kRelayIdleTimeoutSec`). TCP defers half-close (`SHUT_WR`) until the outbound ring drains. UDP sessions can also expire during table rotation.

## 6. Data plane

```mermaid
flowchart LR
    subgraph UP["Adopted TCP uplink"]
        CRX["recv(client_fd) into wire_rx"] --> UOPEN["Open up to 32 frames<br/>in place (in == out)"]
        UOPEN --> WV["Single writev(target_fd, iov)"]
        WV -->|"EAGAIN tail"| URING["Lazy ContiguousByteRing<br/>(256 KiB / 64 KiB hysteresis)"]
    end
    subgraph DOWN["Adopted TCP downlink"]
        TRV["SIP022: recv(65535) past gap<br/>Classic: 4-slot readv(16383) past 18B/16B gaps"] --> DSEAL["Seal headers + payloads<br/>in place (in == out)"]
        DSEAL --> CSND["Single send(client_fd)"]
    end
```

The adopted TCP fast path processes payloads in place. A partial write can leave a tail in a ring buffer.

- On the **downlink**, SIP022 reads up to `65,535 B` directly behind the `18 B` length-header gap (or initial response header), seals in place, and issues one `::send`, avoiding `65,535 + 1 B` tail record splits. Classic AEAD issues a 4-slot `::readv` of `16,383 B` per slot (`65,532 B` max) directly behind the four `18 B` length-header and `16 B` payload-tag gaps, seals the filled slots in place as one contiguous wire slab, and issues one `::send`.
- The **uplink** receives up to `128 KiB` for SIP022 or `64 KiB` for classic AEAD into `wire_rx`, opens up to 32 consecutive frames in place, coalesces adjacent slices into `struct iovec iov[32]`, and flushes via `::writev` before compacting any partial trailing frame. Non-adopted streams (`Ss2022Stream` and `Ss2022TcpLandingStream`) pack multiple sealed chunks into a `128 KiB` `AlignedRawBuf` before calling `write_all`.

```mermaid
flowchart LR
    URX["UDP listener batch<br/>(Linux recvmmsg 64 / BSD recvfrom 64)"] --> UDEC["Raw scratch decrypt +<br/>wire SOCKS5_ADDR view"]
    UDEC --> MRU["2-way MRU session +<br/>UdpTargetWireKey · 22 B inline"]
    MRU --> USND["Inline nonblocking send(target_fd)"]
    DRX["Reactor recv(target_fd)<br/>at udp_server_payload_offset"] --> DENC["Pre-encoded SOCKS5_ADDR +<br/>in-place AEAD seal"]
    DENC --> USENDTO["sendto(udp_fd) via atomic CompactPeerAddr"]
```

On UDP, `serve_udp` drains up to `4 × 64` datagrams per poll wakeup (`recvmmsg` on Linux, `recvfrom(..., MSG_DONTWAIT)` on macOS/BSD), hoists `steady_clock` and Unix timestamps per batch, and reads `AccountSnapshot` via an atomic epoch counter without locking `accounts_mutex_` for each packet. Validated packets look up sessions and targets through two-way MRU caches backed by `FlatHashMap`s keyed by the raw wire `SOCKS5_ADDR` (`UdpTargetWireKey`, inline up to `22 B`), avoiding per-packet string formatting.

Once `Outbound::dial_native` hands `target_fd` to `Ss2022UdpTargetStream::try_adopt_native_udp_fd`, `serve_udp` writes uplink datagrams directly with nonblocking `::send(target_fd)` (ignoring `EMSGSIZE` without tearing down the association), and `SsRelayReactor` receives downlink replies directly at `udp_server_payload_offset`, prepends the cached `SOCKS5_ADDR`, seals in place, and sends to the roaming client endpoint stored in a lock-free IPv4 `CompactPeerAddr`. On `kqueue`, `EVFILT_READ`'s `ev.data` byte count suppresses trailing `EAGAIN` `recv` calls when a single datagram is queued.

Crypto and replay primitives avoid per-packet syscalls and tree allocations. Random salts, 24-byte `XChaCha20` nonces, and padding lengths draw from a thread-private `16 KiB` SIMD `CRYPTO_chacha_20` pool reseeded every `256 KiB` from `RAND_bytes`. Classic `derive_classic_subkey` executes register-resident `HKDF-SHA1` directly over BoringSSL `SHA1_Transform` (reusing `PRK` `ipad`/`opad` midstates). `SaltReplayFilter` uses a two-generation flat open-addressing table (`1 B` hash tag + `8 B` keyed single-block BLAKE3 fingerprint = `9 B/slot`, two-tier `2,048 → 131,072` allocation, `2.25 MiB` total across both active generations at `2 × 65,536` capacity).

On teardown, `~Ss2022Inbound()` signals `StopPipe`, joins the accept and UDP threads, drains handshake workers and `HandshakeWorkerPool`, barriers across all four `SsRelayReactor` shards via `close_owner_sync(this)` (releasing every adopted TCP and UDP descriptor before closing `udp_fd`), and drops its reference to `SsRelayReactor`.

## 7. Configuration

[The module entry point](../src/module.cpp) reads the following settings. A node-level `users` array takes precedence over `settings.users`, `settings.clients` and `settings.peers`, in that order.

| Inbound key | Type | Default | Alias and behavior |
|---|---|---|---|
| `method` | string | required | One of the methods in §1. |
| `transport` | string | `"tcp"` | `network`. Only `udp` and `UDP` select UDP. Each inbound opens one transport. |
| `serverKey` | string | `""` | `password`. With a node-level user list or configured accounts, this is the server key. Without either, the value becomes the single account password and the email is `tag@protocol`. |
| `users` | object array | `[]` | `clients` or `peers`. Accounts can also be added and removed dynamically. |
| Account `email` | string | `""` | Use distinct values. Adding a key under an existing email replaces its entry. |
| Account `password` | string | required for a usable account | `pass` or `key`. Dynamic additions accept `password` or `key`. |

| Landing key | Type | Default | Alias and behavior |
|---|---|---|---|
| `method` | string | required | Same method and protocol restrictions as the inbound. |
| `password` | string | required | `key`. Use the remote account credentials. |

Use a UTF-8 password for classic AEAD. For SIP022, encode raw keys in Base64 or hex. AES-128 requires 16 bytes, AES-256 and ChaCha20 require 32 bytes. For AES EIH, configure the server identity key (`iPSK`) and user keys (`uPSK`). The landing supplies `iPSK:uPSK`. If the server key is unset, the first identity key in a configured chain supplies it.

## 8. Security notes

- SIP022 TCP uses a `±30 s` (`60 s`) timestamp window plus a two-generation sliding salt table (`65 s`/generation) for replay protection. Classic TCP uses a capacity-driven two-generation Bloom filter (`131,072` salts/generation) for this purpose. SIP022 UDP uses a per-session 64-packet sliding bitmap window (`DualSessionReplay` on client landings) backed by a two-generation replay table (`65 s`/generation) independent of the `30 s` idle UDP session cleanup. Classic UDP uses an independent two-generation keyed flat salt table (`65 s`/generation).
- Client return addresses (`CompactPeerAddr`) update only after AEAD authentication and replay acceptance so replayed datagrams from spoofed source addresses cannot hijack active sessions. Evicted or closed UDP sessions abort their target streams and retire adopted `UdpFlow` descriptors immediately.
- In SIP022 multi-user mode (`2022-blake3-aes-128-gcm` and `2022-blake3-aes-256-gcm` with an identity key or multiple accounts), EIH authenticated under `iPSK` is mandatory on both TCP and UDP without falling back to an `O(N)` non-EIH `uPSK` scan.
- Classic TCP authentication or replay failures drain silently until peer EOF or deadline. SIP022 TCP failures close uniformly with `SO_LINGER(0)` RST. To prevent reflection, server and client streams reject `reply_salt == request_salt`.
- `ss2022` nodes refuse classic methods at startup rather than downgrading.
- Passwords, keys, and `serverKey` must never appear in logs, the API, or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `ss2022` | method parsing, BLAKE3 and inline `HKDF-SHA1` cross-check against BoringSSL `HKDF`, AEAD little-endian counter nonce, key decoding (`hex` / `base64` / `iPSK:uPSK`), TCP header/request validation, flat `SaltReplayFilter` capacity/time rotation and idle release, `ClassicSaltBloomFilter`, `DualSessionReplay`, UDP codecs |
| `ss2022_inbound` | UDP receive buffer reuse, end-to-end echo relay, stale timestamp rejection and wrong key rejection with a wire-format SIP022 client |
| `ss2022_landing` | All six methods between inbound and landing, IPv6, failover across landings, two-hop TCP and UDP chains and live `remove_user` |
| `ss2022_landing` | Partial TCP reads across half-close, classic first-packet coalescing and fallback for server-first banners |
| `ss2022_landing` | TCP and UDP replay isolation, reflection rejection, multi-user EIH and rejection of forged or missing EIH |
| `ss2022_landing` | SIP022 UDP return-address protection, replay history after session eviction, `UdpFlow` retirement and continued reception after `8 KiB` datagrams and oversized sends that return `EMSGSIZE` |
| `ss2022_landing` | Native reactor adoption, HTTP `Host` sniffing, exact `Stats` accounting and `2 MiB` of backpressure with a slow peer |
| `ss2022_shutdown` | `HandshakeWorkerPool` concurrent startup failures, fallback to a running worker and concurrent dispatch/shutdown, concurrent incomplete handshakes, TCP and UDP shutdown, listener and worker launch failures, zero descriptor leaks |

## 10. Performance

The benchmark ran in an isolated forked server child process (`Ss2022Inbound` + `Outbound` + `Stats`, excluding client and origin driver threads) on macOS 26.5.1 arm64, AppleClang 21, `-O3`, 4 concurrent flows, `3.0 s` measurement window per run in `Base -> Cand -> Cand -> Base` (ABBA) order against `4a33878` (SDK `2630104`).

| Scenario (4 flows, 3.0 s ABBA mean) | Baseline `4a33878` | Candidate | Delta |
|---|---|---|---|
| `2022-blake3-aes-128-gcm` TCP uplink (`1 Gbit/s`, `1 KiB` writes) | `40.51%` CPU (`3.24 ns/B`), `478,244` syscalls | `24.85%` CPU (`1.98 ns/B`), `303,150` syscalls | `-38.7%` CPU, `-36.6%` syscalls |
| `2022-blake3-aes-128-gcm` TCP downlink (`1 Gbit/s`, `32 KiB`) | `18.23%` CPU (`1.46 ns/B`), `1,976 KiB` phys | `16.70%` CPU (`1.33 ns/B`), `1,696 KiB` phys | `-8.6%` CPU |
| `aes-128-gcm` classic TCP downlink (`1 Gbit/s`, `32 KiB`) | `24.17%` CPU (`1.94 ns/B`), `45,981` syscalls | `20.65%` CPU (`1.66 ns/B`), `34,478` syscalls | `-14.5%` CPU, `-25.0%` syscalls |
| `2022-blake3-aes-128-gcm` UDP uplink (`500 Mbit/s`, `1,000 B`) | `40.98%` CPU (`7.12%` U, `6.56 ns/B`), `137,195` csw | `23.52%` CPU (`3.42%` U, `3.76 ns/B`), `39,500` csw | `-42.7%` CPU, `3.47x` fewer csw |
| `2022-blake3-chacha20-poly1305` UDP uplink (`500 Mbit/s`, `1,000 B`) | `54.48%` CPU (`13.00%` U, `8.71 ns/B`), `184,162` csw | `32.45%` CPU (`8.62%` U, `5.19 ns/B`), `60,385` csw | `-40.4%` CPU, `3.05x` fewer csw |
| `2022-blake3-aes-128-gcm` EIH UDP uplink (`500 Mbit/s`, `1,000 B`) | `45.47%` CPU (`7.91%` U, `7.28 ns/B`), `151,860` csw | `30.59%` CPU (`4.17%` U, `4.90 ns/B`), `66,643` csw | `-32.6%` CPU, `2.28x` fewer csw |
| `aes-128-gcm` classic UDP uplink (`500 Mbit/s`, `1,000 B`) | `69.84%` CPU (`20.69%` U, `11.18 ns/B`), `13,960 KiB` phys | `36.97%` CPU (`7.39%` U, `5.92 ns/B`), `3,808 KiB` phys | `-47.0%` CPU (`2.80x` lower User CPU), `3.67x` lower RAM |
| `chacha20-ietf-poly1305` classic UDP uplink (`500 Mbit/s`, `1,000 B`) | `68.56%` CPU (`23.51%` U, `10.97 ns/B`), `13,896 KiB` phys | `35.29%` CPU (`11.54%` U, `5.64 ns/B`), `3,816 KiB` phys | `-48.5%` CPU (`2.04x` lower User CPU), `3.64x` lower RAM |
| `aes-128-gcm` classic UDP downlink (`500 Mbit/s`, `1,000 B`) | `44.02%` CPU (`7.04 ns/B`), `563,323` syscalls | `41.87%` CPU (`6.70 ns/B`), `476,823` syscalls | `-4.9%` CPU, `-15.4%` syscalls, `0` per-target threads |
| `2022-blake3-aes-128-gcm` UDP downlink (`500 Mbit/s`, `1,000 B`) | `38.56%` CPU (`6.17 ns/B`), `1,424 KiB` phys | `36.90%` CPU (`5.90 ns/B`), `1,272 KiB` phys | `-4.3%` CPU, `0` per-target threads |

On `2022-blake3-aes-128-gcm` TCP uplink with `32 KiB` writes (`1 Gbit/s`), baseline and candidate sit within `1.65 → 1.73 ns/B` (`20.61% → 21.63%` CPU) because large blocking reads already issue one syscall per chunk while the adopted reactor adds one `kevent` readiness check per chunk in exchange for `0` per-connection threads. See [optimization.md §7.6](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md#76-local-protocol-measurements) for cross-protocol comparisons.
