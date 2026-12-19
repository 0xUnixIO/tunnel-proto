# tunnel-proto

[![CI](https://github.com/0xUnixIO/tunnel-proto/actions/workflows/ci.yml/badge.svg)](https://github.com/0xUnixIO/tunnel-proto/actions/workflows/ci.yml)

Rust 实现的隧道协议 SDK，服务端和客户端共用。只含协议本身，与具体平台、具体业务无关。

## 模块

| 模块 | 内容 |
|---|---|
| `anytls` | AnyTLS v2：认证头、帧格式、握手 Settings、padding 方案、服务端会话 |
| `ss` | Shadowsocks 2022（SIP022）：服务端多用户（EIH）、TCP 握手、UDP 单包加解密与防重放窗口、客户端 |
| `uot` | UDP over TCP |
| `addr` | 目标地址（域名在构造时校验，编码时不会截断）和 SOCKS 风格的编解码 |

AnyTLS 服务端会话已与 [sing-anytls](https://github.com/anytls/sing-anytls) 客户端互通验证。

`ss` 的加解密交给 [shadowsocks](https://crates.io/crates/shadowsocks) crate（只编译 2022 系列，AES-GCM 走 aws-lc），这里统一地址类型、认出用户、处理会话。TCP 在使用方给的字节流上握手；UDP 只处理单个包，套接字的收发由使用方负责。

计划中：AnyTLS 客户端会话。

## 边界

SDK 只处理协议本身：AnyTLS 的输入是 TLS 解密之后的字节流，SS 的输入是使用方收到的字节流或 UDP 包。TLS、监听、套接字、路由、计量都由使用方实现。

认证也是这样分：SDK 负责线上格式（AnyTLS 认证头的拆解、SS 的 EIH 用户识别），按密码哈希或 PSK 找到哪个用户、认不出时怎么回应，由使用方决定。

## 兼容

- 与标准 AnyTLS v2 客户端、服务端保持兼容，不改帧格式。
- Settings 里不认识的键会被忽略，扩展信息用新键携带。

## 引用

```toml
[dependencies]
tunnel-proto = { git = "https://github.com/0xUnixIO/tunnel-proto", tag = "v0.2.0" }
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
