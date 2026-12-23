//! 看上去像浏览器在打开一个 HTTP/3 网站：握手装在 QUIC 的 Initial 包和 ClientHello 里，
//! 之后每个包都是 QUIC 短包头的样子；认不出的来客由 [`super::site`] 转给真网站接待。
//!
//! 只是样子，安全仍靠 Tsubasa 自己的握手。ClientHello 的内容照 Chrome 159 的抓包来：扩展的顺序每次打乱，
//! 后量子密钥交换那一份装真正的公钥，ECH 占位那一段本来就是随机的，装认证内容。一个来回就完成后量子交换。
//!
//! ```text
//! 客户端 -> 服务端   X25519 公钥 32、ML-KEM 公钥 1184、nonce 12 | 密文 | 用户提示 8
//! 服务端 -> 客户端   X25519 公钥 32、ML-KEM 密文 1088、nonce 12 | 密文
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::aead::quic::{AES_128, HeaderProtectionKey};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128 as CIPHER_AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use hkdf::Hkdf;
use ml_kem::MlKem768Params;
use ml_kem::kem::DecapsulationKey;
use rand::seq::SliceRandom;
use rand::{Rng, RngExt};
use sha2::Sha256;
use x25519_dalek::StaticSecret;

use super::crypto::{AEAD_TAG_LEN, CAP_PQ, PACKET_OVERHEAD, PROTOCOL_VERSION, aead_open, aead_seal, generate_x25519_keypair, hkdf_expand_32, unix_now_secs};
use super::handshake::{
    HANDSHAKE_MAX_SKEW_SECS, MLKEM_CT_LEN, MLKEM_EK_LEN, SessionKeys, derive_pq_keys, derive_session_keys, mlkem_decapsulate, mlkem_encapsulate, mlkem_keygen,
    parse_init_fields, parse_response_fields, put_fields, user_hint_tag,
};
use super::paths::MAX_PATHS;

/// 握手的每个包都这么大，和 Chrome 一样。
const DATAGRAM: usize = 1250;
const VERSION: [u8; 4] = [0, 0, 0, 1];
/// RFC 9001 第 5.2 节。
const SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
/// X25519MLKEM768。
const HYBRID: [u8; 2] = [0x11, 0xec];
const X25519: [u8; 2] = [0, 0x1d];

pub(super) type Cid = [u8; 8];
/// 客户端到服务端、服务端到客户端的后量子密钥。
pub(super) type HybridKeys = ([u8; 32], [u8; 32]);

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    rand::rng().fill_bytes(&mut b);
    b
}

fn varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend((v as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend((v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// 从别人发来的字节里读，不够就是 `None`。
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    fn uint(&mut self, bytes: usize) -> Option<usize> {
        Some(self.take(bytes)?.iter().fold(0, |v, &b| v << 8 | b as usize))
    }

    /// 前面有 `bytes` 字节长度的一段。
    fn block(&mut self, bytes: usize) -> Option<&'a [u8]> {
        let n = self.uint(bytes)?;
        self.take(n)
    }

    fn varint(&mut self) -> Option<u64> {
        let n = 1usize << (self.0.first()? >> 6);
        let v = self.take(n)?.iter().fold(0u64, |v, &b| v << 8 | b as u64);
        Some(v & ((1u64 << (8 * n - 2)) - 1))
    }
}

/// QUIC 的 Initial 密钥，谁都能从连接编号算出来。
struct InitialKeys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

impl InitialKeys {
    fn new(dcid: &[u8], server: bool) -> Self {
        fn expand(prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) {
            let mut info = (out.len() as u16).to_be_bytes().to_vec();
            info.push(6 + label.len() as u8);
            info.extend(b"tls13 ");
            info.extend(label.as_bytes());
            info.push(0);
            prk.expand(&info, out).expect("short output");
        }
        let mut secret = [0; 32];
        expand(&Hkdf::new(Some(&SALT), dcid), if server { "server in" } else { "client in" }, &mut secret);
        let prk = Hkdf::from_prk(&secret).expect("32-byte secret");
        let (mut key, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
        expand(&prk, "quic key", &mut key);
        expand(&prk, "quic iv", &mut iv);
        expand(&prk, "quic hp", &mut hp);
        Self {
            aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("16-byte key")),
            iv,
            hp: HeaderProtectionKey::new(&AES_128, &hp).expect("16-byte key"),
        }
    }

    fn nonce(&self, pn: u32) -> Nonce {
        let mut n = self.iv;
        for (a, b) in n[8..].iter_mut().zip(pn.to_be_bytes()) {
            *a ^= b;
        }
        Nonce::assume_unique_for_key(n)
    }

    /// 封一个 Initial 包，编号用 `pn_len` 字节。
    fn seal(&self, dcid: &[u8], scid: &[u8], pn: u32, pn_len: usize, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0xc0 | (pn_len as u8 - 1)];
        p.extend(VERSION);
        for id in [dcid, scid] {
            p.push(id.len() as u8);
            p.extend(id);
        }
        p.push(0); // 没有令牌
        p.extend(((pn_len + payload.len() + AEAD_TAG_LEN) as u16 | 0x4000).to_be_bytes());
        let at = p.len();
        p.extend(&pn.to_be_bytes()[4 - pn_len..]);
        let mut body = payload.to_vec();
        self.aead.seal_in_place_append_tag(self.nonce(pn), Aad::from(&p[..]), &mut body).expect("aes-gcm seal");
        p.extend(body);
        let mask = self.hp.new_mask(&p[at + 4..at + 20]).expect("16-byte sample");
        p[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            p[at + i] ^= mask[1 + i];
        }
        p
    }

    /// 拆开数据报开头的 Initial 包，得到内容和编号。
    fn open(&self, datagram: &[u8]) -> Option<(Vec<u8>, u32)> {
        let h = LongHeader::parse(datagram).filter(LongHeader::is_initial)?;
        let end = h.end?;
        let mut p = datagram[..end].to_vec();
        let mask = self.hp.new_mask(p.get(h.at + 4..h.at + 20)?).ok()?;
        p[0] ^= mask[0] & 0x0f;
        let pn_len = (p[0] & 3) as usize + 1;
        let mut pn = 0;
        for i in 0..pn_len {
            p[h.at + i] ^= mask[1 + i];
            pn = pn << 8 | p[h.at + i] as u32;
        }
        let (head, body) = p.split_at_mut(h.at + pn_len);
        let n = self.aead.open_in_place(self.nonce(pn), Aad::from(&*head), body).ok()?.len();
        Some((body[..n].to_vec(), pn))
    }
}

/// 长包头（握手期的包）。
pub(super) struct LongHeader<'a> {
    first: u8,
    version: [u8; 4],
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: bool,
    /// 编号从哪开始。
    at: usize,
    /// 这个包到哪结束；长度不对就没有。
    end: Option<usize>,
}

impl<'a> LongHeader<'a> {
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let mut r = Reader(d);
        let first = r.take(1)?[0];
        if first & 0x80 == 0 {
            return None;
        }
        let version = r.take(4)?.try_into().ok()?;
        let (dcid, scid) = (r.block(1)?, r.block(1)?);
        let mut h = Self { first, version, dcid, scid, token: false, at: 0, end: None };
        if version != VERSION {
            return Some(h);
        }
        if h.is_initial() {
            let n = r.varint()? as usize;
            r.take(n)?;
            h.token = n > 0;
        }
        let n = r.varint()?;
        h.at = d.len() - r.0.len();
        h.end = (n >= 20).then(|| h.at.checked_add(n as usize)).flatten().filter(|&e| e <= d.len());
        Some(h)
    }

    pub fn is_initial(&self) -> bool {
        self.version == VERSION && self.first & 0xf0 == 0xc0
    }

    fn is_handshake(&self) -> bool {
        self.version == VERSION && self.first & 0xf0 == 0xe0
    }
}

/// 攒 CRYPTO 帧里的一条 TLS 消息。
#[derive(Default)]
struct Message(BTreeMap<usize, Vec<u8>>);

impl Message {
    /// 收下一个 Initial 包里的内容。
    fn add(&mut self, frames: &[u8]) -> Option<()> {
        let mut r = Reader(frames);
        while !r.0.is_empty() {
            match r.varint()? {
                0 | 1 => {}
                t @ (2 | 3) => {
                    let _ = (r.varint()?, r.varint()?);
                    for _ in 0..r.varint()? * 2 + 1 {
                        r.varint()?;
                    }
                    if t == 3 {
                        let _ = (r.varint()?, r.varint()?, r.varint()?);
                    }
                }
                6 => {
                    let at = r.varint()? as usize;
                    let n = r.varint()? as usize;
                    let data = r.take(n)?;
                    if at + n > 8192 || self.0.len() >= 128 {
                        return None;
                    }
                    let old = self.0.entry(at).or_default();
                    if old.len() < n {
                        *old = data.to_vec();
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }

    /// 齐了就给出消息的正文。
    fn complete(&self, kind: u8) -> Option<Vec<u8>> {
        let mut all = Vec::new();
        for (&at, d) in &self.0 {
            if at > all.len() {
                break;
            }
            let have = all.len() - at;
            all.extend(d.get(have..).unwrap_or_default());
        }
        let mut r = Reader(&all);
        (r.take(1)?[0] == kind).then_some(())?;
        r.block(3).map(<[u8]>::to_vec)
    }
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut e = kind.to_be_bytes().to_vec();
    e.extend((body.len() as u16).to_be_bytes());
    e.extend(body);
    e
}

/// 从一段扩展里找 `kind`。
fn find_extension(list: &[u8], kind: u16) -> Option<&[u8]> {
    let mut r = Reader(list);
    while !r.0.is_empty() {
        let k = r.uint(2)?;
        let body = r.block(2)?;
        if k == kind as usize {
            return Some(body);
        }
    }
    None
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn transport_params() -> Vec<u8> {
    let mut ours = [0, 0, 0, 1].to_vec();
    let grease = random::<4>().map(|b| b & 0xf0 | 0x0a);
    let at = if rand::rng().random() { 0 } else { 4 };
    ours.splice(at..at, grease);
    let mut spare = vec![0; rand::rng().random_range(0..16)];
    rand::rng().fill_bytes(&mut spare);
    let mut all = vec![
        (0x01, hex("80007530")),
        (0x03, hex("45c0")),
        (0x04, hex("80f00000")),
        (0x05, hex("80600000")),
        (0x06, hex("80600000")),
        (0x07, hex("80600000")),
        (0x08, hex("4064")),
        (0x09, hex("4067")),
        (0x0f, Vec::new()),
        (0x11, [vec![0, 0, 0, 1], ours].concat()),
        (0x20, hex("80010000")),
        (0x3128, b"ORIG".to_vec()),
        (27 + 31 * rand::rng().random_range(1 << 40..1u64 << 56), spare),
    ];
    all.shuffle(&mut rand::rng());
    let mut out = Vec::new();
    for (id, v) in all {
        varint(&mut out, id);
        varint(&mut out, v.len() as u64);
        out.extend(v);
    }
    out
}

/// Chrome 159 的 ClientHello，`sealed` 装在 ECH 占位里。
fn client_hello(name: &str, ek: &[u8], eph: &[u8; 32], sealed: &[u8]) -> Vec<u8> {
    let mut sni = vec![0, (name.len() >> 8) as u8, name.len() as u8];
    sni.extend(name.as_bytes());
    let sni = [&(sni.len() as u16).to_be_bytes()[..], &sni].concat();

    let mut shares = Vec::new();
    shares.extend(HYBRID);
    shares.extend((MLKEM_EK_LEN as u16 + 32).to_be_bytes());
    shares.extend(ek);
    shares.extend(eph);
    shares.extend(X25519);
    shares.extend([0, 32]);
    // Chrome 的两份公钥互不相同，这一份不用
    shares.extend(generate_x25519_keypair().1);
    let shares = [&(shares.len() as u16).to_be_bytes()[..], &shares].concat();

    let mut ech = vec![0, 0, 1, 0, 1, random::<1>()[0], 0, 32];
    ech.extend(generate_x25519_keypair().1);
    ech.extend((sealed.len() as u16).to_be_bytes());
    ech.extend(sealed);

    let mut all = vec![
        extension(0x0000, &sni),
        extension(0x000a, &hex("000811ec001d00170018")),
        extension(0x000d, &hex("0012040308040401050308050501080606010201")),
        extension(0x0010, &hex("0003026833")),
        extension(0x001b, &hex("020002")),
        extension(0x002b, &hex("020304")),
        extension(0x002d, &hex("0101")),
        extension(0x0033, &shares),
        extension(0x0039, &transport_params()),
        extension(0x44cd, &hex("0003026833")),
        extension(0xca34, &hex(TRUST_ANCHORS)),
        extension(0xfe0d, &ech),
    ];
    all.shuffle(&mut rand::rng());
    let all = all.concat();

    let mut body = vec![3, 3];
    body.extend(random::<32>());
    body.extend(hex("0000061301130213030100"));
    body.extend((all.len() as u16).to_be_bytes());
    body.extend(all);
    message(1, &body)
}

const TRUST_ANCHORS: &str = "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f";

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend(body);
    m
}

/// 把 ClientHello 的几段拆碎、打乱，掺上 PING 和填充，正好 `size` 字节。Chrome 也这么做。
fn scramble(hello: &[u8], ranges: &[(usize, usize)], size: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut pieces: Vec<(usize, usize)> = ranges.to_vec();
    for _ in 0..rng.random_range(1..=6) {
        let i = rng.random_range(0..pieces.len());
        let (a, b) = pieces[i];
        if b - a > 1 {
            let cut = rng.random_range(a + 1..b);
            pieces[i] = (a, cut);
            pieces.push((cut, b));
        }
    }
    let mut frames: Vec<Vec<u8>> = pieces
        .into_iter()
        .map(|(a, b)| {
            let mut f = vec![6];
            varint(&mut f, a as u64);
            varint(&mut f, (b - a) as u64);
            f.extend(&hello[a..b]);
            f
        })
        .collect();
    let mut left = size.saturating_sub(frames.iter().map(Vec::len).sum());
    for _ in 0..rng.random_range(4..=10).min(left) {
        frames.push(vec![1]);
        left -= 1;
    }
    frames.shuffle(&mut rng);
    let mut spots = Vec::new();
    while left > 0 {
        let n = if spots.len() >= 5 { left } else { rng.random_range(1..=left) };
        spots.push(n);
        left -= n;
    }
    for n in spots {
        let at = rng.random_range(0..=frames.len());
        frames.insert(at, vec![0; n]);
    }
    frames.concat()
}

/// ECH 占位里的内容有这几种长度。
const SEALED_LENS: [usize; 4] = [144, 176, 208, 240];

fn init_key(psk: &[u8; 32], eph: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(psk, &[&b"tsubasa-quic-init-v1|"[..], eph].concat())
}

fn reply_key(psk: &[u8; 32], eph_c: &[u8; 32], eph_s: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(psk, &[&b"tsubasa-quic-reply-v1|"[..], eph_c, eph_s].concat())
}

fn hint(inbound_psk: &[u8; 32], eph: &[u8; 32], tag: [u8; 8]) -> [u8; 8] {
    let mask = hkdf_expand_32(inbound_psk, &[&b"tsubasa-quic-hint-v1|"[..], eph].concat());
    std::array::from_fn(|i| tag[i] ^ mask[i])
}

/// 握手得到的一切。
pub(super) struct Opened {
    pub keys: SessionKeys,
    pub hybrid: HybridKeys,
    pub look: Short,
}

fn finish(keys: SessionKeys, secret: &[u8; 32], ek: &[u8], ct: &[u8], client: bool) -> Opened {
    let chain = keys.chain.expect("asked for post-quantum");
    Opened { look: Short::new(&hkdf_expand_32(&chain, b"tsubasa-quic-look-v1"), client), hybrid: derive_pq_keys(&chain, secret, ek, ct), keys }
}

/// 客户端这边的一次握手。
pub(super) struct Opening {
    psk: [u8; 32],
    caps: u64,
    sk: StaticSecret,
    eph: [u8; 32],
    dk: DecapsulationKey<MlKem768Params>,
    ek: Vec<u8>,
    hello: Vec<u8>,
    split: (usize, usize),
    dcid: Cid,
    pn: u32,
    keys: InitialKeys,
    peer: InitialKeys,
    /// 收到的 ServerHello 和握手包。路上谁都能伪造，都留着试。
    hellos: Vec<([u8; 32], Vec<u8>)>,
    bodies: Vec<Vec<u8>>,
}

impl Opening {
    pub fn new(name: &str, psk: &[u8; 32], inbound_psk: Option<&[u8; 32]>, caps: u64) -> Self {
        let caps = caps | CAP_PQ;
        let (sk, eph) = generate_x25519_keypair();
        let (dk, ek) = mlkem_keygen();
        let mut rng = rand::rng();
        let len = SEALED_LENS[rng.random_range(0..4usize)];
        let mut pt = vec![0; len - 12 - AEAD_TAG_LEN - 8];
        pt[..8].copy_from_slice(&unix_now_secs().to_be_bytes());
        put_fields(&mut pt[8..], &[PROTOCOL_VERSION, PROTOCOL_VERSION], caps);
        let nonce = random::<12>();
        let mut sealed = nonce.to_vec();
        sealed.extend(aead_seal(&init_key(psk, &eph), &nonce, &pt, &[&eph[..], &ek].concat()));
        sealed.extend(inbound_psk.map_or_else(random, |i| hint(i, &eph, user_hint_tag(psk))));
        let hello = client_hello(name, &ek, &eph, &sealed);
        let dcid = random();
        let split = (rng.random_range(69..=90), hello.len() - rng.random_range(870..=930));
        let (keys, peer) = (InitialKeys::new(&dcid, false), InitialKeys::new(&dcid, true));
        Self { psk: *psk, caps, sk, eph, dk, ek, hello, split, dcid, pn: 0, keys, peer, hellos: Vec::new(), bodies: Vec::new() }
    }

    /// 发一次 ClientHello；没回音就再调用一次，内容不变、包重新封。
    pub fn flight(&mut self) -> [Vec<u8>; 2] {
        let (a, b) = self.split;
        let first = self.pn + 1;
        // Chrome 每次重发前会跳过一个编号
        self.pn += 3;
        let room = |pn_len| DATAGRAM - 18 - pn_len - AEAD_TAG_LEN;
        let one = scramble(&self.hello, &[(0, a), (b, self.hello.len())], room(1));
        let two = scramble(&self.hello, &[(a, b)], room(2));
        [self.keys.seal(&self.dcid, &[], first, 1, &one), self.keys.seal(&self.dcid, &[], first + 1, 2, &two)]
    }

    /// 收到一个数据报；握手成了就给出结果。
    pub fn on_datagram(&mut self, d: &[u8]) -> Option<Opened> {
        let h = LongHeader::parse(d)?;
        if h.is_initial() {
            let (frames, _) = self.peer.open(d)?;
            let mut m = Message::default();
            m.add(&frames)?;
            let hello = parse_server_hello(&m.complete(2)?)?;
            if self.hellos.len() < 8 {
                self.hellos.push(hello);
            }
        } else if h.is_handshake() && self.bodies.len() < 24 {
            self.bodies.push(d[h.at..h.end?].to_vec());
        }
        self.hellos.iter().find_map(|(eph_s, ct)| self.bodies.iter().find_map(|b| self.finish(eph_s, ct, b)))
    }

    fn finish(&self, eph_s: &[u8; 32], ct: &[u8], body: &[u8]) -> Option<Opened> {
        // 前两字节装作编号
        let nonce: [u8; 12] = body.get(2..14)?.try_into().ok()?;
        let pt = aead_open(&reply_key(&self.psk, &self.eph, eph_s), &nonce, &body[14..], &[&eph_s[..], ct].concat())?;
        let id = u32::from_be_bytes(pt.get(8..12)?.try_into().ok()?);
        let (version, caps) = parse_response_fields(&pt[12..])?;
        if id == 0 || version != PROTOCOL_VERSION || caps & CAP_PQ == 0 {
            return None;
        }
        let secret = mlkem_decapsulate(&self.dk, ct)?;
        let keys = derive_session_keys(&self.psk, &self.sk, eph_s, &self.eph, eph_s, version, caps & self.caps, id);
        Some(finish(keys, &secret, &self.ek, ct, true))
    }

    /// 浏览器收到应答后会确认并结束握手，照样发一个，内容没用。
    pub fn farewell(&self, look: &Short) -> Vec<u8> {
        let tail = rand::rng().random_range(70..90);
        let mut frames = vec![2, 0, rand::rng().random_range(1..40), 0, 0];
        frames.resize(DATAGRAM - 18 - 1 - AEAD_TAG_LEN - (17 + tail), 0);
        let mut d = self.keys.seal(&look.cids[0], &[], self.pn, 1, &frames);
        let mut junk = vec![0; tail];
        rand::rng().fill_bytes(&mut junk);
        d.extend(handshake_packet(&look.cids[0], &[], &junk));
        d
    }
}

fn parse_server_hello(body: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let mut r = Reader(body);
    r.take(34)?;
    r.block(1)?;
    r.take(3)?;
    let mut share = Reader(find_extension(r.block(2)?, 0x33)?);
    (share.take(2)? == HYBRID).then_some(())?;
    let share = share.block(2).filter(|s| s.len() == MLKEM_CT_LEN + 32)?;
    Some((share[MLKEM_CT_LEN..].try_into().ok()?, share[..MLKEM_CT_LEN].to_vec()))
}

/// Handshake 类型的包。它的内容除了两端谁也看不懂，`body` 连同编号都是随机的样子。
fn handshake_packet(dcid: &[u8], scid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut p = vec![0xe0 | random::<1>()[0] & 0x0f];
    p.extend(VERSION);
    for id in [dcid, scid] {
        p.push(id.len() as u8);
        p.extend(id);
    }
    p.extend((body.len() as u16 | 0x4000).to_be_bytes());
    p.extend(body);
    p
}

/// 收到的一个完整的 ClientHello，像是我们的客户端发的，还没认证。
pub(super) struct Hello {
    pub eph: [u8; 32],
    ek: Vec<u8>,
    sealed: Vec<u8>,
}

impl Hello {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        r.take(34)?;
        r.block(1)?;
        r.block(2)?;
        r.block(1)?;
        let list = r.block(2)?;
        let mut shares = Reader(Reader(find_extension(list, 0x33)?).block(2)?);
        let share = loop {
            let group = shares.take(2)?;
            let key = shares.block(2)?;
            if group == HYBRID {
                break key;
            }
        };
        let mut ech = Reader(find_extension(list, 0xfe0d)?);
        ech.take(6)?;
        ech.block(2)?;
        let sealed = ech.block(2)?;
        if share.len() != MLKEM_EK_LEN + 32 || !SEALED_LENS.contains(&sealed.len()) {
            return None;
        }
        Some(Self { ek: share[..MLKEM_EK_LEN].to_vec(), eph: share[MLKEM_EK_LEN..].try_into().ok()?, sealed: sealed.to_vec() })
    }

    /// 客户端说自己是哪个用户；没说时是随机的。
    pub fn tag(&self, inbound_psk: &[u8; 32]) -> [u8; 8] {
        hint(inbound_psk, &self.eph, self.sealed[self.sealed.len() - 8..].try_into().expect("8 bytes"))
    }

    /// 是不是用 `psk` 发的。是就给出客户端的能力。
    pub fn authenticate(&self, psk: &[u8; 32], now: u64) -> Option<u64> {
        let nonce = self.sealed[..12].try_into().expect("12 bytes");
        let body = &self.sealed[12..self.sealed.len() - 8];
        let pt = aead_open(&init_key(psk, &self.eph), &nonce, body, &[&self.eph[..], &self.ek].concat())?;
        let at = u64::from_be_bytes(pt[..8].try_into().expect("8 bytes"));
        let (min, max, caps) = parse_init_fields(&pt[8..]);
        (now.abs_diff(at) <= HANDSHAKE_MAX_SKEW_SECS && min <= PROTOCOL_VERSION && max >= PROTOCOL_VERSION).then_some(caps)
    }

    /// 应答认证过的客户端。
    pub fn accept(&self, psk: &[u8; 32], caps: u64, id: u32, dcid: &[u8]) -> Option<(Opened, Reply)> {
        let caps = caps | CAP_PQ;
        let (ct, secret) = mlkem_encapsulate(&self.ek)?;
        let (sk, eph_s) = generate_x25519_keypair();
        let keys = derive_session_keys(psk, &sk, &self.eph, &self.eph, &eph_s, PROTOCOL_VERSION, caps, id);
        let opened = finish(keys, &secret, &self.ek, &ct, false);

        let mut exts = extension(0x2b, &[3, 4]);
        let mut share = HYBRID.to_vec();
        share.extend((MLKEM_CT_LEN as u16 + 32).to_be_bytes());
        share.extend(&ct);
        share.extend(eph_s);
        exts.extend(extension(0x33, &share));
        let mut body = vec![3, 3];
        body.extend(random::<32>());
        body.extend([0, 0x13, 0x01, 0]);
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);

        let reply = Reply {
            key: reply_key(psk, &self.eph, &eph_s),
            aad: [&eph_s[..], &ct].concat(),
            hello: message(2, &body),
            keys: InitialKeys::new(dcid, true),
            scid: opened.look.cids[0],
            dcid: dcid.to_vec(),
            id,
            caps,
            pn: 0,
            tail: rand::rng().random_range(600..1100),
        };
        Some((opened, reply))
    }
}

/// 服务端对一个客户端的应答，可以重发。
pub(super) struct Reply {
    key: [u8; 32],
    aad: Vec<u8>,
    hello: Vec<u8>,
    keys: InitialKeys,
    pub scid: Cid,
    pub dcid: Vec<u8>,
    id: u32,
    caps: u64,
    pn: u32,
    tail: usize,
}

impl Reply {
    /// 前两个包有用，后面是装作证书的，重发时不带。`seen` 是客户端那些包的最大编号。
    pub fn flight(&mut self, seen: u32) -> Vec<Vec<u8>> {
        let mut frames = vec![2];
        varint(&mut frames, seen as u64);
        frames.extend([rand::rng().random_range(1..20), 0, 1]);
        frames.extend([6, 0]);
        varint(&mut frames, self.hello.len() as u64);
        frames.extend(&self.hello);
        frames.resize(DATAGRAM - 18 - 1 - AEAD_TAG_LEN, 0);
        let initial = self.keys.seal(&[], &self.scid, self.pn, 1, &frames);
        self.pn += 1;

        let mut pt = vec![0; DATAGRAM - 17 - 14 - AEAD_TAG_LEN];
        pt[..8].copy_from_slice(&unix_now_secs().to_be_bytes());
        pt[8..12].copy_from_slice(&self.id.to_be_bytes());
        put_fields(&mut pt[12..], &[PROTOCOL_VERSION], self.caps);
        let nonce = random::<12>();
        let mut body = random::<2>().to_vec();
        body.extend(nonce);
        body.extend(aead_seal(&self.key, &nonce, &pt, &self.aad));
        let mut out = vec![initial, handshake_packet(&[], &self.scid, &body)];
        for n in [DATAGRAM - 17, self.tail] {
            if self.pn > 1 {
                break;
            }
            let mut junk = vec![0; n];
            rand::rng().fill_bytes(&mut junk);
            out.push(handshake_packet(&[], &self.scid, &junk));
        }
        out
    }
}

/// 服务端这边正在攒的一个 ClientHello。
pub(super) struct Incoming {
    pub dcid: Vec<u8>,
    keys: InitialKeys,
    message: Message,
    pub seen: u32,
}

impl Incoming {
    pub fn new(dcid: &[u8]) -> Self {
        Self { dcid: dcid.to_vec(), keys: InitialKeys::new(dcid, false), message: Message::default(), seen: 0 }
    }

    /// 收一个数据报。`Err` 表示不是我们的客户端，`Ok(None)` 表示还没齐。
    pub fn add(&mut self, d: &[u8]) -> Result<Option<Hello>, ()> {
        let (frames, pn) = self.keys.open(d).ok_or(())?;
        self.seen = self.seen.max(pn);
        self.message.add(&frames).ok_or(())?;
        match self.message.complete(1) {
            Some(body) => Hello::parse(&body).map(Some).ok_or(()),
            None => Ok(None),
        }
    }
}

/// 数据包的样子：客户端发的是 `首字节 | 连接编号 8 | 掩过的包头 12 | 密文`，服务端发的没有连接编号
/// （客户端握手时报的就是空的）。每条路径一个编号，路径 0 用的就是服务端握手时报的那个。
#[derive(Clone)]
pub(super) struct Short {
    pub cids: Arc<[Cid; MAX_PATHS]>,
    mask: Arc<EncryptingKey>,
    client: bool,
}

impl Short {
    fn new(secret: &[u8; 32], client: bool) -> Self {
        let key = hkdf_expand_32(secret, b"mask");
        let key = UnboundCipherKey::new(&CIPHER_AES_128, &key[..16]).expect("16-byte key");
        Self {
            cids: Arc::new(std::array::from_fn(|i| hkdf_expand_32(secret, &[b'c', b'i', b'd', i as u8])[..8].try_into().expect("8 bytes"))),
            mask: Arc::new(EncryptingKey::ctr(key).expect("ctr key")),
            client,
        }
    }

    /// 比原来的包长多少。
    pub fn overhead(&self) -> usize {
        if self.client { 9 } else { 1 }
    }

    fn apply(&self, head: &mut [u8], sample: &[u8]) {
        let iv: [u8; 16] = sample.try_into().expect("16-byte sample");
        self.mask.less_safe_encrypt(head, EncryptionContext::Iv128(FixedLength::from(iv))).expect("aes-ctr");
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pkt.len() + 9);
        // 自旋位不用，恒为 0；下面五位在 QUIC 里是加密的
        out.push(0x40 | random::<1>()[0] & 0x1f);
        if self.client {
            out.extend(self.cids[(pkt[4] & 0x7f) as usize % MAX_PATHS]);
        }
        let at = out.len();
        out.extend(pkt);
        let (head, sealed) = out[at..].split_at_mut(12);
        self.apply(head, &sealed[..16]);
        out
    }

    pub fn open<'a>(&self, d: &'a mut [u8]) -> Option<&'a mut [u8]> {
        // 收的是对端的样子
        let at = if self.client { 1 } else { 9 };
        if d.len() < at + PACKET_OVERHEAD || d[0] & 0xc0 != 0x40 {
            return None;
        }
        let pkt = &mut d[at..];
        let (head, sealed) = pkt.split_at_mut(12);
        self.apply(head, &sealed[..16]);
        Some(pkt)
    }
}

/// 数据报是短包头的话，连接编号是哪个。
pub(super) fn short_cid(d: &[u8]) -> Option<Cid> {
    (d.first()? & 0xc0 == 0x40).then(|| d.get(1..9)?.try_into().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: [u8; 32] = [7; 32];

    /// 数据报给服务端，打乱顺序、重复都行。
    fn receive(flight: &[Vec<u8>]) -> (Hello, Incoming) {
        let mut i = Incoming::new(LongHeader::parse(&flight[0]).unwrap().dcid);
        let hello = flight.iter().find_map(|d| i.add(d).unwrap());
        (hello.unwrap(), i)
    }

    /// RFC 9001 附录 A：编号 8394c8f03e515708 的密钥，客户端和服务端各一份。
    #[test]
    fn initial_keys_are_quic() {
        let dcid = hex("8394c8f03e515708");
        let server = InitialKeys::new(&dcid, true);
        assert_eq!(InitialKeys::new(&dcid, false).iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(server.iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
        // A.3 服务端的 Initial 包
        let frames = hex(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a120013010000",
            "2e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"
        ));
        let sealed = server.seal(&[], &hex("f067a5502a4262b5"), 1, 2, &frames);
        assert_eq!(sealed[..22].to_vec(), hex("cf000000010008f067a5502a4262b5004075c0d95a48"));
        assert_eq!(server.open(&sealed).unwrap(), (frames, 1));
    }

    #[test]
    fn one_round_trip_agrees_on_everything() {
        for _ in 0..20 {
            let mut c = Opening::new("www.example.com", &PSK, None, 2);
            let mut flight = c.flight().to_vec();
            flight.reverse();
            flight.insert(1, flight[0].clone());
            assert!(flight.iter().all(|d| d.len() == DATAGRAM));
            let (hello, i) = receive(&flight);
            assert!(hello.authenticate(&[8; 32], unix_now_secs()).is_none());
            assert!(hello.authenticate(&PSK, unix_now_secs() + 600).is_none());
            let caps = hello.authenticate(&PSK, unix_now_secs()).unwrap();
            let (s, mut reply) = hello.accept(&PSK, caps, 99, &i.dcid).unwrap();
            let sent = reply.flight(i.seen);
            assert!(sent.iter().map(Vec::len).sum::<usize>() < 2 * DATAGRAM * 3);
            let opened = sent.iter().rev().find_map(|d| c.on_datagram(d)).unwrap();
            assert_eq!((opened.hybrid, opened.keys.session_id, opened.keys.capabilities), (s.hybrid, 99, 3));
            assert_eq!(LongHeader::parse(&sent[0]).unwrap().scid, opened.look.cids[0]);
            assert_eq!(c.farewell(&opened.look).len(), DATAGRAM);

            let pkt: Vec<u8> = (0..60).map(|i| if i == 4 { 0x83 } else { i }).collect();
            let mut up = opened.look.wrap(&pkt);
            assert_eq!((short_cid(&up).unwrap(), up.len()), (s.look.cids[3], 69));
            assert_eq!(s.look.open(&mut up).unwrap(), pkt);
            let mut down = s.look.wrap(&pkt);
            assert_eq!(down.len(), 61);
            assert_eq!(opened.look.open(&mut down).unwrap(), pkt);
        }
    }

    /// 重发的包重新封过，丢哪一半都能和前一次的拼起来。
    #[test]
    fn halves_of_two_flights_make_one_hello() {
        let mut c = Opening::new("a.example", &PSK, Some(&[9; 32]), 0);
        let (one, two) = (c.flight(), c.flight());
        assert_ne!(one[1], two[1]);
        let (hello, _) = receive(&[one[0].clone(), two[1].clone()]);
        assert_eq!(hello.tag(&[9; 32]), user_hint_tag(&PSK));
    }

    #[test]
    fn a_forged_answer_does_not_end_the_handshake() {
        let mut c = Opening::new("a.example", &PSK, None, 0);
        let flight = c.flight();
        let (hello, i) = receive(&flight);
        for d in hello.accept(&[8; 32], 0, 1, &i.dcid).unwrap().1.flight(2) {
            assert!(c.on_datagram(&d).is_none());
        }
        let sent = hello.accept(&PSK, 0, 2, &i.dcid).unwrap().1.flight(2);
        assert!(sent.iter().any(|d| c.on_datagram(d).is_some_and(|o| o.keys.session_id == 2)));
    }

    #[test]
    fn garbage_is_refused_without_panicking() {
        let flight = Opening::new("a.example", &PSK, None, 0).flight();
        let dcid = LongHeader::parse(&flight[0]).unwrap().dcid.to_vec();
        for n in 0..flight[0].len() {
            assert!(Incoming::new(&dcid).add(&flight[0][..n]).is_err());
            let _ = LongHeader::parse(&random::<64>()[..n.min(64)]);
        }
        for _ in 0..2000 {
            let junk = random::<200>();
            let n = rand::rng().random_range(0..200usize);
            let _ = (Message::default().add(&junk[..n]), Hello::parse(&junk[..n]), parse_server_hello(&junk[..n]));
        }
    }

    /// 长名字也装得下。
    #[test]
    fn long_names_fit() {
        for _ in 0..50 {
            let name = format!("{}.example.com", "a".repeat(63));
            assert!(Opening::new(&name, &PSK, None, 0).flight().iter().all(|d| d.len() == DATAGRAM));
        }
    }
}
