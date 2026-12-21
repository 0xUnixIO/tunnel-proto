# tunnel-proto

[![CI](https://github.com/0xUnixIO/tunnel-proto/actions/workflows/ci.yml/badge.svg)](https://github.com/0xUnixIO/tunnel-proto/actions/workflows/ci.yml)

Rust 实现的隧道协议 SDK，服务端和客户端共用。只含协议本身，与具体平台、具体业务无关。

## 模块

| 模块 | 内容 |
|---|---|
| `anytls` | AnyTLS v2：认证头、帧格式、握手 Settings、padding 方案、服务端会话 |
| `ss` | Shadowsocks 2022（SIP022）：服务端多用户（EIH）、TCP 握手、UDP 单包加解密与防重放窗口、客户端 |
| `nyx` | TLS-Native 零冗余传输层：TLS Exporter 信道绑定、动态掩码微帧头（1~8B）、自适应填充与防重放 |
| `tsubasa` | 抗丢包自适应 UDP 隧道协议：Argon2id + X25519 + ML-KEM-768、GF(256) 自适应 FEC + HARQ、Drop-Window 自动探测与整形、乱序重排与多路径调度（含可选 `cli` 转发工具） |
| `uot` | UDP over TCP |
| `addr` | 目标地址（域名在构造时校验，编码时不会截断）和 SOCKS 风格的编解码 |

AnyTLS 服务端会话已与 [sing-anytls](https://github.com/anytls/sing-anytls) 客户端互通验证。

`ss` 的加解密交给 [shadowsocks](https://crates.io/crates/shadowsocks) crate（只编译 2022 系列，AES-GCM 走 aws-lc），这里统一地址类型、认出用户、处理会话。TCP 在使用方给的字节流上握手；UDP 只处理单个包，套接字的收发由使用方负责。

计划中：AnyTLS 客户端会话。

## 边界

SDK 只处理协议本身：AnyTLS 的输入是 TLS 解密之后的字节流，SS 的输入是使用方收到的字节流或 UDP 包。TLS、监听、套接字、路由、计量都由使用方实现。

认证也是这样分：SDK 负责线上格式（AnyTLS 认证头的拆解、SS 的 EIH 用户识别），按密码哈希或 PSK 找到哪个用户、认不出时怎么回应，由使用方决定。

## 性能基准

以下数据均在 Apple M5（`darwin/arm64`，`--release`，单线程 Tokio）实测得到：

### 流协议对比（`cargo run --release --example bench_nyx`，128 MiB / 32 KiB chunk，`duplex` 内存通道）

| 协议 / 配置 | 耗时 | 吞吐量 |
|---|---:|---:|
| Raw Duplex（明文基线） | 20.36 ms | 6286.9 MiB/s (`52.74 Gbps`) |
| **Nyx**（No Padding） | 18.87 ms | **6782.2 MiB/s** (`56.89 Gbps`) |
| **Nyx**（Adaptive Padding） | 23.21 ms | **5515.1 MiB/s** (`46.26 Gbps`) |
| **Nyx**（4-Conn Pool + Adaptive） | 7.09 ms | **18062.2 MiB/s** (`151.52 Gbps`) |
| **AnyTLS v2**（明文帧，未含外层 TLS） | 10.87 ms | **11771.2 MiB/s** (`98.74 Gbps`) |
| **SS-2022**（`2022-blake3-aes-128-gcm`） | 34.99 ms | **3657.8 MiB/s** (`30.68 Gbps`) |

### Tsubasa UDP 隧道（`cargo run --release --example bench_tsubasa`，1200 B/pkt，`aws-lc-rs` 硬件加速）

| 测试项 | 耗时 | 吞吐量 | 包速率 |
|---|---:|---:|---:|
| **AEAD Seal+Open**（`AES-256-GCM`） | 71.9 ms | **1592.5 MiB/s** (`13.36 Gbps`) | 1391.6 kpps |
| **Obfs Wrap+Unwrap**（`AES-256-CTR`） | 40.3 ms | **2839.8 MiB/s** (`23.82 Gbps`) | 2481.4 kpps |
| **GF(256) FEC 编解码**（`k=16` 丢 3 包恢复） | 59.1 ms | **619.5 MiB/s** (`5.20 Gbps`) | 541.4 kpps |
| **E2E UDP 回环**（No FEC / No Obfs，10,574/20,000） | 712.4 ms | 17.0 MiB/s (`142.5 Mbps`) | 14.8 kpps |
| **E2E UDP 回环**（FEC k=16 + Obfs + PQ，11,241/20,000） | 994.9 ms | 12.9 MiB/s (`108.5 Mbps`) | 11.3 kpps |

*(注：E2E UDP 压测在无控速突发连发 20,000 包时受限于本机 macOS 内核回环缓冲丢包。)*

## 兼容

- 与标准 AnyTLS v2 客户端、服务端保持兼容，不改帧格式。
- Settings 里不认识的键会被忽略，扩展信息用新键携带。

## 引用

```toml
[dependencies]
tunnel-proto = { git = "https://github.com/0xUnixIO/tunnel-proto", tag = "v0.2.1" }
```

本地联调时，可以在使用方的 `.cargo/config.toml` 里指向本地目录：

```toml
[patch."https://github.com/0xUnixIO/tunnel-proto"]
tunnel-proto = { path = "../tunnel-proto" }
```

## 开发

CI 在 Linux、macOS、Windows 上跑检查和测试，另外编译 iOS 真机与模拟器版本。Windows 本地编译需要装 [NASM](https://www.nasm.us/)。

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## 版本

发布后的 tag 不再移动；改动记在 [CHANGELOG](CHANGELOG.md)。

## 许可证

按 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 任选其一。
