# Shadowsocks Design

- Repository: `kerlico/shadowsocks` (module `shadowsocks`, config aliases `ss2022`, `ss`, `shadowsocks`)
- Role: server inbound (TCP + UDP) and landing dialer
- Interoperability: shadowsocks-rust SIP022 (2022 edition) and SIP004 classic AEAD
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**

| Group | Methods |
|---|---|
| `ss2022` (SIP022) | `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` |
| `ss` / `shadowsocks` (classic AEAD, SIP004) | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` |

Both over TCP and UDP. Multi-user EIH (`iPSK:uPSK` keys plus a `serverKey`) is supported on `ss2022` nodes.
A node configured as `ss2022` rejects classic methods at startup.

**Supported landing**: the same method families via `make_ss2022_landing`.
**Not supported**: stream ciphers (RC4-MD5, `aes-256-cfb`, …), `ssr`, and the legacy `table` mode.

## 2. Interoperability

The reference is shadowsocks-rust (SIP022 / SIP004). `tests/ss2022.cpp` checks the crypto against the official formulas: key decoding (hex, base64, `iPSK:uPSK`), subkey derivation, the official 12-byte little-endian counter nonce, and the TCP/UDP packet codecs. `tests/inbound.cpp` and `tests/landing.cpp` run hand-rolled official wire-format clients against the inbound and the landing.

## 3. Architecture

```mermaid
flowchart TB
    CLI["external shadowsocks client"]
    subgraph IN["src/inbound.cpp · Ss2022Inbound"]
        TCP["TCP listener: salt + length-prefixed<br/>AEAD chunks, timestamp window"]
        UDP["UDP listener: per-session state,<br/>EIH header, nonce window"]
        KEYS["per-user key table<br/>(blake3 + iPSK server key)"]
    end
    CRYPT["src/ss2022.cpp · crypto + codec"]
    B3["third_party/blake3<br/>(Apache-2.0)"]
    OUT["kerlico-outbound (SDK)"]
    LAND["make_ss2022_landing"]
    RMT["remote shadowsocks server"]
    CLI --> TCP & UDP
    TCP & UDP --> KEYS --> CRYPT
    CRYPT --> B3
    TCP -- "Handoff" --> OUT
    UDP -- "Handoff per session" --> OUT
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/ss2022.cpp/.hpp` | methods, key / subkey derivation (BLAKE3), AEAD frame codec, TCP request parsing, UDP packet codecs (`kerlico::ss2022`) |
| `src/inbound.cpp/.hpp` | `Ss2022Inbound`: TCP + UDP listeners, salt/nonce handling, replay filters, user table, and `make_ss2022_landing` |
| `src/module.cpp` | `kerlico::modules::shadowsocks()`: JSON → inbound / landing |
| `third_party/blake3` | official BLAKE3 C reference (Apache-2.0), SIMD selected per architecture |

## 4. Wire format

Each TCP direction starts with a random salt. The classic first chunk contains the target address and optional payload. SIP022 uses an authenticated first header (type, timestamp, length, plus the request salt in the response) and an authenticated first body. A client body begins with the target, padding length and padding. Later records carry an authenticated big-endian length followed by an authenticated payload, with a 16-byte tag for each. The classic payload limit is 16,383 bytes and the SIP022 limit is 65,535 bytes.

| UDP method | Datagram |
|---|---|
| Classic | Random salt, then the authenticated target address and payload |
| SIP022 AES | Encrypted 16-byte session and packet IDs, optional client identity headers, then an authenticated body |
| SIP022 ChaCha | 24-byte nonce, then authenticated session and packet IDs and body |

The SIP022 body carries the direction, timestamp, client session ID in replies, padding length, padding, address and payload.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as Ss2022Inbound
    participant O as Outbound
    participant T as target
    C->>I: salt + first chunk
    I->>I: derive subkey (BLAKE3), check timestamp window
    I->>I: authenticate user key (or EIH identity)
    alt valid
        I->>O: Handoff(tag, user, target, stream)
        O->>T: dial
        loop chunks
            C->>I: length + payload (AEAD)
            I-->>C: relayed replies (server salt)
        end
    else stale timestamp or bad key
        I-->>C: drop (no reply)
    end
```

```mermaid
stateDiagram-v2
    [*] → FirstChunk
    FirstChunk → Authenticated : subkey ok, timestamp ok, key ok
    FirstChunk → Dropped : any check fails
    Authenticated → Relaying
    Relaying → Relaying : session-id changes on salt change
    Relaying → [*] : connection closes
```

## 6. Data plane

```mermaid
flowchart LR
    RX["Wire slab"] --> AUTH["Open authenticated payload"]
    AUTH -->|Fits| DEST["Caller buffer"]
    AUTH -->|Short read| PIN["In-place plaintext and tag"]
    PIN -->|Drain before refill| DEST
    ADDR["Classic target address"] --> SEAL["BoringSSL sealv"]
    DATA["First payload"] --> SEAL
    SEAL --> TX["Contiguous wire slab"]
```

Both TCP directions open whole records directly into the caller's buffer when it fits. A short read keeps the authenticated remainder in the receive slab. Reads and sniffing drain it before a refill can move the bytes. The classic landing seals its target address and first payload as one record without assembling a temporary plaintext. A dedicated mutex serializes the first record with the 50 ms address-only fallback. The reader can drain replies after that record even when a large write blocks. Failed classic handshakes drain until EOF or the handshake deadline.

UDP decoding returns a view into receiver scratch. The inbound checks authentication, timestamp and replay as applicable before handing the payload to a target. Under the target mutex, a waiting SDK reader receives one datagram directly. Further arrivals own their queued bytes before scratch is reused, with the existing limits of 256 packets and 256 KiB per target. The internal lookup key ends in a two-byte port. SIP022 AES header processing retains one BoringSSL key schedule per direction per thread and clears it on key change or thread exit. Classic packets still derive independent subkeys from fresh salts.

Both listeners poll the same SDK `StopPipe`. On teardown, signalling the pipe wakes both threads even if the platform cannot shut down a listening socket. The TCP listener is nonblocking and accepted streams use blocking I/O. The listener closes after the accept thread exits. UDP closes after the receiver and reply workers exit. Workers signal completion under the lifetime mutex. A failed listener launch releases its socket and preserves the other listener, if present. A failed worker launch drops only the accepted socket or newly registered UDP target.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `method` | string | required | — | one of the methods above |
| `transport` | string | `"tcp"` | `network` | `tcp` or `udp` |
| `serverKey` | string | — | `password` in single-user mode | base64 iPSK for EIH |

Per-user fields: `email`, `password` (alias `pass`, or `key`), base64 / hex raw key, or `iPSK:uPSK` for EIH users.

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `method` | string | required | — | |
| `password` | string | required | `key` | |

## 8. Security notes

- Replay protection: timestamp window on the first chunk, a per-session packet window on SIP022 UDP, a separate salt filter on classic UDP, and a classic-salt bloom filter on TCP. Failures drop silently — no distinguishable error replies.
- `ss2022` nodes refuse classic methods at startup rather than silently downgrading.
- Keys and `serverKey` never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `ss2022` | method parsing, subkey / identity-subkey derivation, AEAD roundtrip with the official nonce, key decoding (hex / base64 / `iPSK:uPSK`), TCP header parsing, UDP scratch views, key changes, tampering, EIH, XChaCha20, classic split-record equivalence |
| `ss2022_inbound` | end-to-end with a hand-rolled SIP022 client: relay through an echo, stale timestamp and bad key rejected |
| `ss2022_landing` | inbound ↔ landing over all six methods, TCP partial reads across half-close, domain ATYP preservation, burst UDP delivery, multi-user EIH, IPv6, multi-landing failover |
| `ss2022_shutdown` | concurrent incomplete handshakes, TCP and UDP shutdown, listener and worker launch failures, descriptor recovery |

## 10. Performance

The table compares ordinary C++ `operator new` calls across the entire process against `33db23e` on macOS 26.5.1 arm64, Apple Clang 21, Release. A single AES-128-GCM landing sent 1,000 sequential 1,200-byte UDP requests through the matching inbound to an IPv4 loopback echo after 16 warmups. The driver checked each reply and slept 150 µs before the next request.

| Method | Calls before / after | Requested bytes before / after |
|---|---:|---:|
| Classic | 4,002 / 2,000 | 1,412,096 / 192,000 |
| SIP022 | 1,002 / 0 | 1,204,096 / 0 |

This workload usually finds a waiting reader. Bursts can still allocate queue storage. The two classic replay filters each allocate a salt entry for every round trip. A separate 4 KiB short-read test with increasing record sizes eliminated the transient plaintext allocations on both TCP peers. Paced CPU measurements varied with the scheduling interval, so these counts imply no general throughput gain. See [optimization.md §7.3](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared verification procedure.
