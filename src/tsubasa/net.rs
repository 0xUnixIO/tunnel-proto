//! 会话收发用的套接字。测试时可以换成内存里的线路，配合虚拟时钟得到可重复的结果。

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use super::tcp::{Dialed, Hub};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;

/// 套接字缓冲想要的大小。系统默认约 200 KB，只够存两百来个包，一次突发就会丢；
/// 实际能给多少受系统上限（Linux 的 `net.core.rmem_max`）限制。
const BUFFER: usize = 4 << 20;

pub(super) enum Socket {
    Udp(UdpSocket),
    /// 客户端走 TCP 的退路。
    Dialed(Dialed),
    /// 服务端收 TCP 的那一头。
    Hub(Hub),
    #[cfg(test)]
    Line(std::sync::Arc<super::lossy::End>),
}

impl Socket {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let s = std::net::UdpSocket::bind(addr)?;
        s.set_nonblocking(true)?;
        let r = socket2::SockRef::from(&s);
        let _ = r.set_recv_buffer_size(BUFFER);
        let _ = r.set_send_buffer_size(BUFFER);
        Ok(Self::Udp(UdpSocket::from_std(s)?))
    }

    /// 正在走 TCP 的退路。
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Dialed(_))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Udp(s) => s.local_addr(),
            Self::Dialed(s) => Ok(s.local_addr()),
            Self::Hub(s) => Ok(s.local_addr()),
            #[cfg(test)]
            Self::Line(s) => Ok(s.addr),
        }
    }

    pub async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Udp(s) => s.send_to(data, to).await,
            Self::Dialed(s) => Ok(s.send(data)),
            Self::Hub(s) => Ok(s.send(data, to)),
            #[cfg(test)]
            Self::Line(s) => Ok(s.send(data)),
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(s) => s.recv_from(buf).await,
            Self::Dialed(s) => Ok(s.recv(buf).await),
            Self::Hub(s) => Ok(s.recv(buf).await),
            #[cfg(test)]
            Self::Line(s) => Ok(s.recv(buf).await),
        }
    }
}

/// 换下来的套接字再收这么久：对端还不知道换了，路上的包仍会送到旧的。
const LINGER: Duration = Duration::from_secs(3);

/// 会话的各个套接字，每条路径一个，可以中途更换。
pub(super) struct Sockets {
    slots: Vec<RwLock<Arc<Socket>>>,
    changed: Vec<watch::Sender<()>>,
}

impl Sockets {
    pub fn new(sockets: Vec<Socket>) -> Self {
        Self { changed: sockets.iter().map(|_| watch::Sender::new(())).collect(), slots: sockets.into_iter().map(|s| RwLock::new(Arc::new(s))).collect() }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn get(&self, i: usize) -> Arc<Socket> {
        self.slots[i % self.slots.len()].read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn replace(&self, i: usize, s: Socket) {
        *self.slots[i].write().unwrap_or_else(|e| e.into_inner()) = Arc::new(s);
        self.changed[i].send_replace(());
    }

    pub async fn send(&self, i: usize, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        self.get(i).send_to(data, to).await
    }

    pub fn receiver(self: &Arc<Self>, i: usize) -> Receiver {
        Receiver { changed: self.changed[i].subscribe(), now: self.get(i), old: None, all: self.clone(), i }
    }
}

/// 收一个位置上的包，换了套接字就跟着换。
pub(super) struct Receiver {
    all: Arc<Sockets>,
    i: usize,
    now: Arc<Socket>,
    old: Option<(Arc<Socket>, Instant)>,
    changed: watch::Receiver<()>,
}

impl Receiver {
    pub async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut spare = [0u8; 4096];
        loop {
            let old = self.old.clone();
            tokio::select! {
                r = self.now.recv_from(buf) => return r,
                _ = self.changed.changed() => {
                    let new = self.all.get(self.i);
                    self.old = Some((std::mem::replace(&mut self.now, new), Instant::now() + LINGER));
                }
                r = async {
                    match &old {
                        Some((s, until)) => tokio::time::timeout_at(*until, s.recv_from(&mut spare)).await,
                        None => std::future::pending().await,
                    }
                } => match r {
                    Ok(Ok((n, from))) => {
                        let n = n.min(buf.len());
                        buf[..n].copy_from_slice(&spare[..n]);
                        return Ok((n, from));
                    }
                    _ => self.old = None,
                }
            }
        }
    }
}
