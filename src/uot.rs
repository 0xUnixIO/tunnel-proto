//! UDP-over-TCP：AnyTLS 用它在流里承载 UDP。

use std::io;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::addr::{self, Host, Target};

/// 来源是 IP 时包头最长的字节数：地址（类型 1 + IPv6 16 + 端口 2）加长度 2。
/// 服务端回包的来源总是 IP，按这个长度给包头留位置即可。
pub const MAX_IP_HEADER: usize = 1 + 16 + 2 + 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}

/// 目标是约定的魔法域名时，这个流承载的是 UDP。
pub fn detect(t: &Target) -> Option<Version> {
    match &t.host {
        Host::Domain(d) if &**d == "sp.v2.udp-over-tcp.arpa" => Some(Version::V2),
        Host::Domain(d) if &**d == "sp.udp-over-tcp.arpa" => Some(Version::V1),
        _ => None,
    }
}

/// `Some` 表示固定目标，之后每个包都不再带地址。
pub async fn read_request<R: AsyncRead + Unpin>(r: &mut R, v: Version) -> io::Result<Option<Target>> {
    if v == Version::V1 {
        return Ok(None);
    }
    let connect = r.read_u8().await? != 0;
    let target = addr::read(r, addr::SOCKS).await?;
    Ok(connect.then_some(target))
}

/// 读一个包。整包读完才返回，调用方丢弃它也不会让后续数据错位。
pub async fn read_packet<R: AsyncRead + Unpin>(r: &mut R, fixed: Option<&Target>, payload: &mut Vec<u8>) -> io::Result<Option<Target>> {
    let target = match fixed {
        Some(_) => None,
        None => Some(addr::read(r, addr::UOT).await?),
    };
    let len = r.read_u16().await? as usize;
    payload.resize(len, 0);
    r.read_exact(payload).await?;
    Ok(target)
}

/// 写包头，负载由调用方紧跟着写入。
pub fn put_packet_header<B: BufMut>(out: &mut B, source: Option<&Target>, len: u16) {
    if let Some(s) = source {
        addr::write(out, s, addr::UOT);
    }
    out.put_u16(len);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packet_round_trip() {
        let t = Target::domain("dns.example", 53).unwrap();
        for fixed in [None, Some(&t)] {
            let mut b = Vec::new();
            put_packet_header(&mut b, fixed.is_none().then_some(&t), 3);
            b.extend(b"abc");
            let mut p = Vec::new();
            let got = read_packet(&mut &b[..], fixed, &mut p).await.unwrap();
            assert_eq!((got.as_ref(), &p[..]), (fixed.is_none().then_some(&t), &b"abc"[..]));
        }
    }

    #[test]
    fn ip_header_fits_the_reserved_room() {
        let v6: Target = "[2606:4700::1]:53".parse::<std::net::SocketAddr>().unwrap().into();
        let mut b = Vec::new();
        put_packet_header(&mut b, Some(&v6), 0);
        assert_eq!(b.len(), MAX_IP_HEADER);
    }

    #[test]
    fn detects_magic_domains() {
        assert_eq!(detect(&Target::domain("sp.v2.udp-over-tcp.arpa", 0).unwrap()), Some(Version::V2));
        assert_eq!(detect(&Target::domain("example.com", 0).unwrap()), None);
    }
}
