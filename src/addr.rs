//! 目标地址，以及 SOCKS 风格的地址编码。

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Deref;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(Domain),
}

/// 域名：非空，不超过 255 字节，不含空白和控制字符。只能经 [`Domain::new`] 构造，所以编码时不会被截断。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Domain(Box<str>);

impl Domain {
    /// 地址编码里长度只占一个字节。
    pub const MAX_LEN: usize = 255;

    pub fn new(name: &str) -> io::Result<Self> {
        if name.is_empty() || name.len() > Self::MAX_LEN || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(invalid("invalid domain"));
        }
        Ok(Self(name.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for Domain {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    /// 不合法的域名（空、超过 255 字节、含空白或控制字符）返回错误。
    pub fn domain(name: &str, port: u16) -> io::Result<Self> {
        Ok(Self { host: Host::Domain(Domain::new(name)?), port })
    }
}

impl From<SocketAddr> for Target {
    fn from(a: SocketAddr) -> Self {
        Self { host: Host::Ip(a.ip()), port: a.port() }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Ip(ip) => write!(f, "{ip}:{}", self.port),
            Host::Domain(d) => write!(f, "{d}:{}", self.port),
        }
    }
}

/// 地址族字节的取值。SOCKS 与 UoT 的编码只差这三个数字。
#[derive(Clone, Copy, Debug)]
pub struct Family {
    v4: u8,
    v6: u8,
    domain: u8,
}

/// SOCKS5 取值，AnyTLS 与 Shadowsocks 使用。
pub const SOCKS: Family = Family { v4: 0x01, v6: 0x04, domain: 0x03 };
/// UDP-over-TCP 逐包地址使用的取值。
pub const UOT: Family = Family { v4: 0x00, v6: 0x01, domain: 0x02 };

pub async fn read<R: AsyncRead + Unpin>(r: &mut R, family: Family) -> io::Result<Target> {
    let kind = r.read_u8().await?;
    let host = if kind == family.v4 {
        let mut b = [0u8; 4];
        r.read_exact(&mut b).await?;
        Host::Ip(Ipv4Addr::from(b).into())
    } else if kind == family.v6 {
        let mut b = [0u8; 16];
        r.read_exact(&mut b).await?;
        Host::Ip(unmap(Ipv6Addr::from(b)))
    } else if kind == family.domain {
        let len = r.read_u8().await? as usize;
        let mut b = vec![0u8; len];
        r.read_exact(&mut b).await?;
        parse_host(b)?
    } else {
        return Err(invalid("unknown address family"));
    };
    let port = r.read_u16().await?;
    Ok(Target { host, port })
}

pub fn write<B: BufMut>(out: &mut B, target: &Target, family: Family) {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.put_u8(family.v4);
            out.put_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.put_u8(family.v6);
            out.put_slice(&ip.octets());
        }
        Host::Domain(d) => {
            // `Domain` 构造时已保证不超过 255 字节。
            out.put_u8(family.domain);
            out.put_u8(d.len() as u8);
            out.put_slice(d.as_bytes());
        }
    }
    out.put_u16(target.port);
}

/// 有的客户端把 IP 字面量当域名发，这里还原成 IP，免得多查一次 DNS。
pub(crate) fn parse_host(raw: Vec<u8>) -> io::Result<Host> {
    let s = String::from_utf8(raw).map_err(|_| invalid("domain is not utf-8"))?;
    let domain = Domain::new(&s)?;
    let literal = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(&s);
    match literal.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => Ok(Host::Ip(unmap(ip))),
        Ok(ip) => Ok(Host::Ip(ip)),
        Err(_) => Ok(Host::Domain(domain)),
    }
}

pub(crate) fn unmap(ip: Ipv6Addr) -> IpAddr {
    ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
}

pub(crate) fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn round_trip(t: Target, family: Family) {
        let mut b = Vec::new();
        write(&mut b, &t, family);
        assert_eq!(read(&mut &b[..], family).await.unwrap(), t);
    }

    #[tokio::test]
    async fn all_families_round_trip() {
        for family in [SOCKS, UOT] {
            round_trip("1.2.3.4:443".parse::<SocketAddr>().unwrap().into(), family).await;
            round_trip("[2606:4700::1]:53".parse::<SocketAddr>().unwrap().into(), family).await;
            round_trip(Target::domain("example.com", 80).unwrap(), family).await;
            round_trip(Target::domain(&"a".repeat(255), 80).unwrap(), family).await;
        }
    }

    #[tokio::test]
    async fn ip_literal_in_domain_field_becomes_ip() {
        let raw = b"\x03\x077.7.7.7\x00\x35";
        let t = read(&mut &raw[..], SOCKS).await.unwrap();
        assert_eq!(t, "7.7.7.7:53".parse::<SocketAddr>().unwrap().into());
    }

    #[test]
    fn domains_are_validated() {
        assert!(Target::domain(&"a".repeat(256), 80).is_err(), "超过 255 字节");
        assert!(Target::domain("", 80).is_err());
        assert!(Target::domain("a b", 80).is_err());
        assert!(Target::domain("a\x7f", 80).is_err());
        assert_eq!(Target::domain("example.com", 80).unwrap().to_string(), "example.com:80");
    }

    #[tokio::test]
    async fn rejects_garbage() {
        assert!(read(&mut &b"\x09"[..], SOCKS).await.is_err());
        assert!(read(&mut &b"\x03\x00\x00\x50"[..], SOCKS).await.is_err());
        assert!(read(&mut &b"\x03\x03a b\x00\x50"[..], SOCKS).await.is_err());
        assert!(read(&mut &b"\x01\x01\x02"[..], SOCKS).await.is_err());
    }
}
