//! Tsubasa 协议单元测试与端到端集成测试。

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::timeout;
use tunnel_proto::tsubasa::calib::Calibrator;
use tunnel_proto::tsubasa::crypto::{ReplayWindow, derive_psk, open_data_packet, pack_counter, seal_data_packet};
use tunnel_proto::tsubasa::fec::{FecDecoder, FecEncoder, adaptive_repairs};
use tunnel_proto::tsubasa::frame::{FragReassembler, Frame, KeepaliveKind};
use tunnel_proto::tsubasa::handshake::{
    build_handshake_init, build_handshake_response, derive_pq_keys, mlkem_decapsulate, mlkem_encapsulate, mlkem_keygen, parse_handshake_init,
    parse_handshake_response,
};
use tunnel_proto::tsubasa::obfs::{Obfuscator, PrefixStyle};
use tunnel_proto::tsubasa::reorder::ReorderBuffer;
use tunnel_proto::tsubasa::session::{TsubasaClient, TsubasaConfig, TsubasaServer};
use tunnel_proto::tsubasa::shaping::{ShapeConfig, ShapingPolicy};

#[test]
fn test_handshake_and_pq_roundtrip() {
    let psk = derive_psk(b"correct horse battery staple");
    let (pending, init_pkt) = build_handshake_init(&psk, 1);
    assert!((128..=280).contains(&init_pkt.len()));

    let now = tunnel_proto::tsubasa::crypto::unix_now_secs();
    let parsed = parse_handshake_init(&psk, &init_pkt, now).expect("valid init");
    assert_eq!(parsed.capabilities, 1);

    let (srv_keys, resp_pkt) = build_handshake_response(&psk, &parsed, 1, 0x12345678).expect("valid resp");
    assert!((128..=280).contains(&resp_pkt.len()));

    let cli_keys = parse_handshake_response(&psk, &pending, &resp_pkt).expect("client parse");
    assert_eq!(cli_keys.session_id, 0x12345678);
    assert_eq!(cli_keys.key_c2s, srv_keys.key_c2s);
    assert_eq!(cli_keys.key_s2c, srv_keys.key_s2c);
    assert_eq!(cli_keys.chain, srv_keys.chain);

    // ML-KEM-768 升级
    let (dk, ek) = mlkem_keygen();
    let (ct, ss_srv) = mlkem_encapsulate(&ek).expect("encapsulate");
    let ss_cli = mlkem_decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(ss_srv, ss_cli);

    let chain = cli_keys.chain.unwrap();
    let pq_cli = derive_pq_keys(&chain, &ss_cli, &ek, &ct);
    let pq_srv = derive_pq_keys(&chain, &ss_srv, &ek, &ct);
    assert_eq!(pq_cli, pq_srv);
}

#[test]
fn test_obfs_and_replay_window() {
    let psk = [0x42u8; 32];
    let obfs = Obfuscator::new(&psk, PrefixStyle::TlsRecord);
    let pkt = seal_data_packet(&psk, 7, pack_counter(0, 1, 42), b"hello tsubasa");
    let wrapped = obfs.wrap(&pkt);
    assert_eq!(&wrapped[..3], &[0x17, 0x03, 0x03]);
    let unwrapped = obfs.unwrap(&wrapped).expect("unwrap");
    assert_eq!(unwrapped, pkt);

    let (sid, ctr, pt) = open_data_packet(&psk, &unwrapped).expect("open");
    assert_eq!(sid, 7);
    assert_eq!(ctr, pack_counter(0, 1, 42));
    assert_eq!(pt, b"hello tsubasa");

    let mut rw = ReplayWindow::new();
    assert!(rw.accept(100));
    assert!(!rw.accept(100)); // 重复拒绝
    assert!(rw.accept(50)); // 乱序在 8128 窗口内接受
    assert!(rw.accept(9000));
    assert!(!rw.accept(50)); // 超出窗口拒绝
}

#[test]
fn test_fec_gf256_recovery_and_harq() {
    let mut enc = FecEncoder::new(16);
    let mut dec = FecDecoder::new(32);

    let payloads: Vec<Vec<u8>> = (0..8).map(|i| format!("packet-payload-{i:04}-data").into_bytes()).collect();
    for p in &payloads {
        enc.push_source(p.clone());
    }
    let (gen_id, k, e, repairs) = enc.flush(3).expect("flush");
    assert_eq!(k, 8);

    // 模拟丢弃 3 个源包（索引 1, 4, 6），仅送达其余 5 个源包 + 3 个修复包
    let mut recovered_count = 0;
    for (idx, p) in payloads.iter().enumerate() {
        if idx == 1 || idx == 4 || idx == 6 {
            continue;
        }
        recovered_count += dec.insert_source(gen_id, idx as u16, p.clone()).len();
    }
    for (seed, coded) in repairs {
        recovered_count += dec.insert_repair(gen_id, k, e, seed, coded).len();
    }
    assert_eq!(recovered_count, 8);

    // HARQ: 测试多丢 1 个包后通过 NACK 补发恢复
    let mut enc2 = FecEncoder::new(16);
    let mut dec2 = FecDecoder::new(32);
    for p in &payloads[..4] {
        enc2.push_source(p.clone());
    }
    let (g2, k2, e2, rep2) = enc2.flush(1).expect("flush 2");
    // 丢掉 2 个包（0, 2），1 个修复包不够解
    dec2.insert_source(g2, 1, payloads[1].clone());
    dec2.insert_source(g2, 3, payloads[3].clone());
    let rec = dec2.insert_repair(g2, k2, e2, rep2[0].0, rep2[0].1.clone());
    assert!(rec.is_empty());

    let nacks = dec2.pending_nacks(3);
    assert_eq!(nacks.len(), 1);
    let (_, _, extra) = enc2.extra_repairs(g2, 1).expect("extra");
    let rec2 = dec2.insert_repair(g2, k2, e2, extra[0].0, extra[0].1.clone());
    assert_eq!(rec2.len(), 2);

    assert!(adaptive_repairs(0.10, 16, 0, 0.001) >= 4);
}

#[test]
fn test_frame_shaping_calib_and_reorder() {
    let frames = vec![
        Frame::Data { seq: 42, data: b"abc".to_vec() },
        Frame::Keepalive(KeepaliveKind::MigrateProof { old_packet: vec![1, 2, 3] }),
        Frame::FecCfg { repairs: 3, loss: 1000, flags: 1 },
        Frame::PortsReply { ports: vec![15300, 15301] },
    ];
    for f in frames {
        let enc = f.encode_padded(64);
        let dec = Frame::decode(&enc).expect("decode");
        assert_eq!(dec, f);
    }

    // Drop-Window 整形测试
    let shape = ShapeConfig { low: 312, high: 532, largest: 1380, outer_overhead: 0 };
    let pt_target = shape.target_plaintext_len(350);
    assert!(pt_target + 28 > 532);

    let mut msg_id = 1;
    let frags = shape.packetize_datagram(10, &mut msg_id, &vec![0xAA; 1600], ShapingPolicy::Auto);
    assert!(frags.len() >= 2);
    let mut reasm = FragReassembler::new(Duration::from_secs(2));
    let mut out = None;
    for f in frags {
        if let Frame::Frag { message, seq, offset, total, data } = f {
            out = reasm.insert(message, seq, offset, total, &data);
        }
    }
    let (r_seq, r_data) = out.expect("reassembled");
    assert_eq!(r_seq, 10);
    assert_eq!(r_data.len(), 1600);

    // Calibrator 二分探测模拟（模拟窗口 [320, 520] 被丢弃）
    let mut cal = Calibrator::new(1380);
    let mut req = cal.start();
    let mut done: Option<tunnel_proto::tsubasa::calib::CalibResult> = None;
    for _ in 0..30 {
        if let Some(res) = done {
            assert!((318..=324).contains(&res.low), "low={}", res.low);
            assert!((518..=524).contains(&res.high), "high={}", res.high);
            break;
        }
        if let Some((round, probes)) = req.take() {
            for (sz, _) in probes {
                if !(320..=520).contains(&sz) {
                    let (nr, d) = cal.on_probe(round, sz);
                    if nr.is_some() {
                        req = nr;
                    }
                    if d.is_some() {
                        done = d;
                    }
                }
            }
            if req.is_none() && done.is_none() {
                // 模拟超时推进
                std::thread::sleep(Duration::from_millis(610));
                let (nr, d) = cal.poll();
                req = nr;
                done = d;
            }
        }
    }
    assert!(cal.is_done());

    // ReorderBuffer 乱序重排
    let mut rb = ReorderBuffer::new(true, Duration::from_millis(30));
    assert_eq!(rb.push(0, b"p0".to_vec()), vec![b"p0".to_vec()]);
    assert!(rb.push(2, b"p2".to_vec()).is_empty());
    assert_eq!(rb.push(1, b"p1".to_vec()), vec![b"p1".to_vec(), b"p2".to_vec()]);
}

#[tokio::test]
async fn test_e2e_udp_tunnel_with_pq_fec_obfs() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let probe = tokio::net::UdpSocket::bind(bind).await.unwrap();
    let srv_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut srv_cfg = TsubasaConfig::from_password("super-secret-test-key");
    srv_cfg.obfs = true;
    srv_cfg.pq = true;
    srv_cfg.fec = true;
    srv_cfg.fec_gen = 4;

    let mut cli_cfg = srv_cfg.clone();
    cli_cfg.paths = 2;
    cli_cfg.calibrate = false;

    let server = TsubasaServer::bind(vec![srv_addr], srv_cfg).await.unwrap();
    let srv_task = tokio::spawn(async move {
        let stream = server.accept().await.unwrap();
        while let Some(msg) = stream.recv().await {
            let mut echo = b"echo:".to_vec();
            echo.extend_from_slice(&msg);
            stream.send(&echo).await.unwrap();
        }
    });

    let client = TsubasaClient::connect(srv_addr, cli_cfg).await.unwrap();
    // 等待 ML-KEM-768 密钥交换完成
    tokio::time::sleep(Duration::from_millis(80)).await;

    for i in 0..5 {
        let msg = format!("hello-tsubasa-{i}").into_bytes();
        client.send(&msg).await.unwrap();
        let reply = timeout(Duration::from_secs(2), client.recv()).await.expect("recv timeout").unwrap();
        let mut expected = b"echo:".to_vec();
        expected.extend_from_slice(&msg);
        assert_eq!(reply, expected);
    }

    srv_task.abort();
}

/// 丢弃服务端：已有会话结束、端口释放，可以马上换新 PSK 重新绑定；旧 PSK 再也握不上手。
#[tokio::test]
async fn test_server_drop_ends_sessions_and_frees_port() {
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let quick = |password: &str| {
        let mut cfg = TsubasaConfig::from_password(password);
        cfg.pq = false;
        cfg.calibrate = false;
        cfg
    };
    let old_cfg = quick("old-key");
    let new_cfg = quick("new-key");

    let server = TsubasaServer::bind(vec![addr], old_cfg.clone()).await.unwrap();
    let client = TsubasaClient::connect(addr, old_cfg.clone()).await.unwrap();
    let stream = timeout(Duration::from_secs(2), server.accept()).await.expect("accept timeout").unwrap();
    client.send(b"ping").await.unwrap();
    assert_eq!(timeout(Duration::from_secs(2), stream.recv()).await.expect("recv timeout").as_deref(), Some(&b"ping"[..]));

    drop(server);
    assert!(timeout(Duration::from_secs(2), stream.recv()).await.expect("session should end after server drop").is_none());
    drop(stream);

    // 收包和维护任务退出后端口才放开，最多等一秒
    let mut rebound = None;
    for _ in 0..20 {
        match TsubasaServer::bind(vec![addr], new_cfg.clone()).await {
            Ok(s) => {
                rebound = Some(s);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(e) => panic!("rebind: {e}"),
        }
    }
    let server = rebound.expect("port still held after server drop");

    let stale = timeout(Duration::from_millis(1500), TsubasaClient::connect(addr, old_cfg)).await;
    assert!(!matches!(stale, Ok(Ok(_))), "old PSK must not handshake with the new server");

    let client = TsubasaClient::connect(addr, new_cfg).await.unwrap();
    let stream = timeout(Duration::from_secs(2), server.accept()).await.expect("accept timeout").unwrap();
    client.send(b"pong").await.unwrap();
    assert_eq!(timeout(Duration::from_secs(2), stream.recv()).await.expect("recv timeout").as_deref(), Some(&b"pong"[..]));
}

#[tokio::test]
async fn test_multi_user_o1_eih_and_fallback() {
    use tunnel_proto::tsubasa::crypto::derive_psk;
    let inbound_psk = derive_psk(b"inbound-shared");
    let alice_psk = derive_psk(b"alice-secret");
    let bob_psk = derive_psk(b"bob-secret");

    let mut scfg = TsubasaConfig::from_psk(inbound_psk);
    scfg.pq = false;
    scfg.calibrate = false;
    let server = TsubasaServer::bind_multi(vec![SocketAddr::from(([127, 0, 0, 1], 0))], scfg, vec![(101, alice_psk)]).await.unwrap();
    let port = {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        drop(probe);
        // 用本地未占用端口重新绑定测试
        0u16
    };
    let _ = port;
    drop(server);

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);

    let mut scfg = TsubasaConfig::from_psk(inbound_psk);
    scfg.pq = false;
    scfg.calibrate = false;
    let server = TsubasaServer::bind_multi(vec![addr], scfg, vec![(101, alice_psk)]).await.unwrap();

    // 1. Alice 走 O(1) EIH 提示握手
    let mut alice_cfg = TsubasaConfig::from_psk(alice_psk);
    alice_cfg.inbound_psk = Some(inbound_psk);
    alice_cfg.pq = false;
    alice_cfg.calibrate = false;
    let c_alice = TsubasaClient::connect(addr, alice_cfg).await.unwrap();
    let s_alice = timeout(Duration::from_secs(2), server.accept()).await.unwrap().unwrap();
    assert_eq!(s_alice.user_id(), 101);
    c_alice.send(b"alice-eih").await.unwrap();
    assert_eq!(s_alice.recv().await.as_deref(), Some(&b"alice-eih"[..]));

    // 2. 热更新增加 Bob（不断开 Alice），Bob 不带 EIH 也可直接连入
    server.set_users(vec![(101, alice_psk), (202, bob_psk)]);
    let mut bob_cfg = TsubasaConfig::from_psk(bob_psk);
    bob_cfg.pq = false;
    bob_cfg.calibrate = false;
    let c_bob = TsubasaClient::connect(addr, bob_cfg).await.unwrap();
    let s_bob = timeout(Duration::from_secs(2), server.accept()).await.unwrap().unwrap();
    assert_eq!(s_bob.user_id(), 202);
    c_bob.send(b"bob-direct").await.unwrap();
    assert_eq!(s_bob.recv().await.as_deref(), Some(&b"bob-direct"[..]));
}
