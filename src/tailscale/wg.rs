//! 基于 `boringtun` 的纯 Rust WireGuard 数据面封装/解封（零 unsafe，兼容 iOS/macOS）。

use std::io;
use std::net::IpAddr;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

#[derive(Debug, PartialEq, Eq)]
pub enum WgAction<'a> {
    Done,
    WriteToNetwork(&'a [u8]),
    WriteToTunnelV4(&'a [u8]),
    WriteToTunnelV6(&'a [u8]),
}

pub struct WgTunnel {
    tunn: Tunn,
}

impl WgTunnel {
    pub fn new(local_priv: &[u8; 32], peer_pub: &[u8; 32], keepalive_secs: Option<u16>) -> io::Result<Self> {
        let sk = StaticSecret::from(*local_priv);
        let pk = PublicKey::from(*peer_pub);
        let tunn = Tunn::new(sk, pk, None, keepalive_secs, 0, None);
        Ok(Self { tunn })
    }

    pub fn encapsulate<'a>(&mut self, ip_packet: &[u8], dst: &'a mut [u8]) -> io::Result<WgAction<'a>> {
        map_result(self.tunn.encapsulate(ip_packet, dst))
    }

    pub fn decapsulate<'a>(&mut self, wg_packet: &[u8], dst: &'a mut [u8]) -> io::Result<WgAction<'a>> {
        map_result(self.tunn.decapsulate(None, wg_packet, dst))
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> io::Result<WgAction<'a>> {
        map_result(self.tunn.update_timers(dst))
    }
}

fn map_result(res: TunnResult<'_>) -> io::Result<WgAction<'_>> {
    match res {
        TunnResult::Done => Ok(WgAction::Done),
        TunnResult::Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("wireguard error: {e:?}"))),
        TunnResult::WriteToNetwork(b) => Ok(WgAction::WriteToNetwork(b)),
        TunnResult::WriteToTunnelV4(b, _ip) => Ok(WgAction::WriteToTunnelV4(b)),
        TunnResult::WriteToTunnelV6(b, _ip) => Ok(WgAction::WriteToTunnelV6(b)),
    }
}

pub fn format_allowed_ip(ip: IpAddr, prefix: u8) -> String {
    format!("{ip}/{prefix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::generate_keypair;

    #[test]
    fn wireguard_handshake_and_ipv4_round_trip() {
        let (a_priv, a_pub) = generate_keypair();
        let (b_priv, b_pub) = generate_keypair();

        let mut a = WgTunnel::new(&a_priv, a_pub_bytes(&b_pub), None).unwrap();
        let mut b = WgTunnel::new(&b_priv, a_pub_bytes(&a_pub), None).unwrap();

        let mut buf_a = vec![0u8; 2048];
        let mut buf_b = vec![0u8; 2048];

        // Minimal valid IPv4 packet (20B header + 4B payload)
        let mut ip_pkt = vec![0u8; 24];
        ip_pkt[0] = 0x45;
        ip_pkt[2..4].copy_from_slice(&24u16.to_be_bytes());
        ip_pkt[9] = 17;
        ip_pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        ip_pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);

        // 1. A encapsulates -> triggers handshake initiation
        let WgAction::WriteToNetwork(init_msg) = a.encapsulate(&ip_pkt, &mut buf_a).unwrap() else {
            panic!("expected handshake init");
        };
        let init_copy = init_msg.to_vec();

        // 2. B decapsulates init -> produces handshake response
        let WgAction::WriteToNetwork(resp_msg) = b.decapsulate(&init_copy, &mut buf_b).unwrap() else {
            panic!("expected handshake resp");
        };
        let resp_copy = resp_msg.to_vec();

        // 3. A decapsulates resp -> completes handshake (may emit queued packet or keepalive)
        if let WgAction::WriteToNetwork(msg) = a.decapsulate(&resp_copy, &mut buf_a).unwrap() {
            let copy = msg.to_vec();
            let _ = b.decapsulate(&copy, &mut buf_b).unwrap();
        }

        // 4. Now A encapsulates IPv4 packet -> B decapsulates plaintext!
        let WgAction::WriteToNetwork(data_msg) = a.encapsulate(&ip_pkt, &mut buf_a).unwrap() else {
            panic!("expected encrypted data packet");
        };
        let data_copy = data_msg.to_vec();
        let WgAction::WriteToTunnelV4(plain) = b.decapsulate(&data_copy, &mut buf_b).unwrap() else {
            panic!("expected plaintext ipv4 packet");
        };
        assert_eq!(plain, ip_pkt.as_slice());
    }

    fn a_pub_bytes(k: &crate::tailscale::Key32) -> &[u8; 32] {
        k.as_bytes()
    }
}
