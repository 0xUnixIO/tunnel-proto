//! 隧道协议：AnyTLS、Shadowsocks 2022 与 UoT 的编解码和会话规则，服务端与客户端共用。
//!
//! 只放协议本身，不放 TLS、监听、认证、路由和计量；这些由使用方实现。

pub mod addr;
pub mod anytls;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod nyx;
pub mod ss;
pub mod tailscale;
pub mod tsubasa;
pub mod uot;
