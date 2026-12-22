//! 隧道协议：AnyTLS、Shadowsocks 2022 与 UoT 的编解码和会话规则，服务端与客户端共用。
//!
//! 只放协议本身，不放 TLS、监听、认证、路由和计量；这些由使用方实现。

pub mod addr;
#[cfg(feature = "anytls")]
pub mod anytls;
#[cfg(feature = "ffi")]
pub mod ffi;
#[cfg(feature = "nyx")]
pub mod nyx;
#[cfg(feature = "ss")]
pub mod ss;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "tsubasa")]
pub mod tsubasa;
pub mod uot;
