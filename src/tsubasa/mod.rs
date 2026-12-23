//! Tsubasa 协议：面向高丢包、乱序、特定包长丢弃与 UDP 受限网络的自适应抗丢包隧道协议。
//!
//! 协议栈层次（从外到内）：
//! - 可选伪装成浏览器的 QUIC 访问（见 `quic`）
//! - 或可选混淆层（AES-256-CTR + 随机/TLS 记录头前缀）
//! - 握手包（X25519 + Argon2id PSK + AES-256-GCM + 可选 ML-KEM-768 后量子混合）或数据包
//! - 帧层（DATA/FRAG、FECDATA/FECREPAIR/FECDATAR/NACK/FECCFG、PROBEREQ/PROBE/SHAPECFG、ACK/PORTS/KEEPALIVE/KEM）
//! - 会话层（GF(256) 自适应 FEC + HARQ、乱序重排缓冲、Drop-Window 自动探测与整形、多路径调度）

pub mod calib;
pub mod crypto;
pub mod fec;
pub mod frame;
pub mod handshake;
#[cfg(test)]
mod lossy;
mod net;
pub mod obfs;
pub mod paths;
mod quic;
mod rate;
pub mod reorder;
pub mod session;
pub mod shaping;
mod site;
pub mod stream;
mod stripe;
mod tcp;
