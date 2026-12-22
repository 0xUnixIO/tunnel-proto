//! AnyTLS v2。TLS 由调用方终止，这里处理的是解密后的字节。

pub mod padding;
pub mod server;

use std::collections::HashMap;
use std::io;

use bytes::BytesMut;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// 帧头：命令 1 字节，流号 4 字节，负载长度 2 字节。
pub const HEADER: usize = 7;
pub const MAX_PAYLOAD: usize = u16::MAX as usize;

/// 连接开头的认证头：sha256(密码) 32 字节，加 2 字节的填充长度，随后是这么多字节的填充。
pub const AUTH_LEN: usize = 34;

/// 认证头里的密码哈希。
pub fn password_hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cmd {
    Waste = 0,
    Syn = 1,
    Push = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
    UpdatePadding = 6,
    SynAck = 7,
    HeartRequest = 8,
    HeartResponse = 9,
    ServerSettings = 10,
}

impl Cmd {
    fn from_u8(v: u8) -> Option<Self> {
        use Cmd::*;
        [Waste, Syn, Push, Fin, Settings, Alert, UpdatePadding, SynAck, HeartRequest, HeartResponse, ServerSettings].get(v as usize).copied()
    }
}

/// 写帧头。`len` 不能超过 [`MAX_PAYLOAD`]，更长的数据要拆成多帧。
pub fn put_header(out: &mut [u8], cmd: Cmd, stream: u32, len: usize) {
    debug_assert!(len <= MAX_PAYLOAD);
    out[0] = cmd as u8;
    out[1..5].copy_from_slice(&stream.to_be_bytes());
    out[5..7].copy_from_slice(&(len as u16).to_be_bytes());
}

/// 握手时交换的键值表。不认识的键必须忽略，扩展信息靠新键携带，不破坏兼容。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings(HashMap<String, String>);

impl Settings {
    pub fn parse(raw: &[u8]) -> Self {
        let text = String::from_utf8_lossy(raw);
        Self(text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect())
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
    pub fn version(&self) -> u32 {
        self.get("v").and_then(|v| v.parse().ok()).unwrap_or(1)
    }
}

/// 多条流共用的连接的写端。
///
/// [`write_frame`](Self::write_frame) 可以随时取消：没写完的部分留在这里，下一次写入先把它补完，
/// 所以一条流中途结束不会让后面的帧错位。
pub struct FrameWriter<W> {
    io: W,
    left: BytesMut,
}

/// 丢弃时把还没写出的部分存回去。
struct Unsent<'a> {
    left: &'a mut BytesMut,
    frame: &'a [u8],
}

impl Drop for Unsent<'_> {
    fn drop(&mut self) {
        self.left.extend_from_slice(self.frame);
    }
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    pub fn new(io: W) -> Self {
        Self { io, left: BytesMut::new() }
    }

    /// 写出一个或多个完整的帧并刷新。
    pub async fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if !self.left.is_empty() {
            // 先并到一起再写，这样在补写途中被取消，这一帧也不会丢
            self.left.extend_from_slice(frame);
            self.io.write_all_buf(&mut self.left).await?;
            self.left = BytesMut::new();
        } else {
            let mut rest = Unsent { left: &mut self.left, frame };
            while !rest.frame.is_empty() {
                let n = self.io.write(rest.frame).await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                rest.frame = &rest.frame[n..];
            }
        }
        self.io.flush().await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.io.shutdown().await
    }
}
