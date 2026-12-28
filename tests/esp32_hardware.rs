//! Live Physical ESP32-D0WD-V3 BeeKEM End-to-End Security & Partition-Merge Test!
//!
//! Run against a flashed ESP32 (`pio run -e esp32dev -t upload`) with:
//!   BEEKEM_ESP32_ADDR=192.168.x.y:14555 BEEKEM_SWARM_CFG=secrets/beekem_swarm.json \
//!     cargo test --test esp32_hardware -- --ignored --nocapture

use ed25519_dalek::{Signer, SigningKey};
use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::beekem::{
    cipher_to_u8, derive_mlkem_from_seed, derive_x25519_from_seed, hex_decode,
    packetize_beekem_filtered, ApplyOpOutcome, BeeKemDecryptStatus, BeeKemMember, BeeKemMode,
    BeeKemProvisioningConfig, BeeKemReassembler, SwarmFilterSlot,
};
use sec_mavlink::messages::standard::{Attitude, Heartbeat};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

#[allow(dead_code)]
#[derive(Debug)]
struct Bka9Ack {
    status: u8,
    in_group: bool,
    num_heads: u8,
    conflicted: bool,
    revoked_mask: u16,
    lamport: u32,
    free_heap: u32,
    tree_ram: u32,
    total_us: u32,
    verify_us: u32,
    kem_us: u32,
    key_rot: u32,
    tree_hash_prefix: [u8; 8],
}

fn parse_bka9(b: &[u8]) -> Option<Bka9Ack> {
    if b.len() != 48 || &b[0..4] != b"BKA9" {
        return None;
    }
    let mut th = [0u8; 8];
    th.copy_from_slice(&b[40..48]);
    Some(Bka9Ack {
        status: b[6],
        in_group: b[7] != 0,
        num_heads: b[8],
        conflicted: b[9] != 0,
        revoked_mask: u16::from_be_bytes([b[10], b[11]]),
        lamport: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        free_heap: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
        tree_ram: u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
        total_us: u32::from_be_bytes([b[24], b[25], b[26], b[27]]),
        verify_us: u32::from_be_bytes([b[28], b[29], b[30], b[31]]),
        kem_us: u32::from_be_bytes([b[32], b[33], b[34], b[35]]),
        key_rot: u32::from_be_bytes([b[36], b[37], b[38], b[39]]),
        tree_hash_prefix: th,
    })
}

fn drain(sock: &UdpSocket) {
    let _ = sock.set_nonblocking(true);
    let mut tmp = [0u8; 1024];
    while sock.recv(&mut tmp).is_ok() {}
    let _ = sock.set_nonblocking(false);
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
}

fn send_chunked(sock: &UdpSocket, frame: &[u8], filter: &SwarmFilterSlot) {
    let chunks = packetize_beekem_filtered(frame, filter);
    for (i, ch) in chunks.iter().enumerate() {
        assert!(ch.len() <= 250);
        sock.send(ch).unwrap();
        if chunks.len() > 1 && i + 1 < chunks.len() {
            std::thread::sleep(Duration::from_millis(3));
        }
    }
}

fn wait_bka9(sock: &UdpSocket, timeout_ms: u64) -> Option<Bka9Ack> {
    let mut buf = [0u8; 1024];
    let dl = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < dl {
        if let Ok(n) = sock.recv(&mut buf) {
            if let Some(a) = parse_bka9(&buf[..n]) {
                return Some(a);
            }
        }
    }
    None
}

fn build_swarm(
    cfg: &BeeKemProvisioningConfig,
    n: usize,
    mode: BeeKemMode,
    suite: CipherSuite,
) -> (Vec<BeeKemMember>, SigningKey) {
    let mut ed_seeds = Vec::new();
    let mut leaf_seeds = Vec::new();
    let mut ed_pks = Vec::new();
    let mut x_pks = Vec::new();
    let mut mlkem_eks = Vec::new();
    for i in 0..n {
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        es.copy_from_slice(&hex_decode(&cfg.member_ed25519_seeds_hex[i]).unwrap());
        ls.copy_from_slice(&hex_decode(&cfg.member_leaf_seeds_hex[i]).unwrap());
        ed_pks.push(SigningKey::from_bytes(&es).verifying_key().to_bytes());
        x_pks.push(derive_x25519_from_seed(&ls).1);
        if mode == BeeKemMode::PqHybrid {
            mlkem_eks.push(*derive_mlkem_from_seed(&ls).encapsulation_key().as_bytes());
        }
        ed_seeds.push(es);
        leaf_seeds.push(ls);
    }
    let mut init_sec = [0u8; 32];
    init_sec.copy_from_slice(&hex_decode(&cfg.initial_group_secret_hex).unwrap());
    let pq_slice = if mode == BeeKemMode::PqHybrid {
        Some(mlkem_eks.as_slice())
    } else {
        None
    };
    let members = (0..n)
        .map(|i| {
            BeeKemMember::new_from_mission_roster_with_pq(
                cfg.group_id,
                n,
                i,
                mode,
                suite,
                ed_seeds[i],
                leaf_seeds[i],
                &ed_pks,
                &x_pks,
                pq_slice,
                &init_sec,
            )
            .unwrap()
        })
        .collect();
    (members, SigningKey::from_bytes(&ed_seeds[0]))
}

fn reconfig(
    sock: &UdpSocket,
    lsk: &SigningKey,
    gid: u16,
    n: usize,
    mode: BeeKemMode,
    leaf: usize,
    seq: u16,
) -> Bka9Ack {
    let mut pkt = Vec::with_capacity(76);
    pkt.extend_from_slice(b"BK00");
    pkt.extend_from_slice(&gid.to_be_bytes());
    pkt.push(n as u8);
    pkt.push(mode as u8);
    pkt.push(cipher_to_u8(CipherSuite::ChaCha20Poly1305));
    pkt.push(leaf as u8);
    pkt.extend_from_slice(&seq.to_be_bytes());
    let mut h = Sha256::new();
    h.update(b"BEEKEM-RECFG");
    h.update(&pkt);
    pkt.extend_from_slice(&lsk.sign(&h.finalize()).to_bytes());

    for _ in 0..5 {
        drain(sock);
        sock.send(&pkt).unwrap();
        if let Some(a) = wait_bka9(sock, 2000) {
            if a.status == 1 && a.lamport == 0 && a.num_heads == 1 {
                return a;
            }
        }
    }
    panic!("ESP32 failed to acknowledge BK00 reconfig ({:?})", mode);
}

#[test]
#[ignore = "Physical ESP32 required: set BEEKEM_ESP32_ADDR and BEEKEM_SWARM_CFG"]
fn physical_esp32_beekem_split_merge_and_security() {
    let addr = std::env::var("BEEKEM_ESP32_ADDR").expect("Set BEEKEM_ESP32_ADDR");
    let cfg_path = std::env::var("BEEKEM_SWARM_CFG").expect("Set BEEKEM_SWARM_CFG");
    let cfg: BeeKemProvisioningConfig =
        serde_json::from_str(&fs::read_to_string(cfg_path).unwrap()).unwrap();

    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.connect(&addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();

    for (seq_idx, mode) in [BeeKemMode::Classical, BeeKemMode::PqHybrid].into_iter().enumerate() {
        let (mut swarm, lsk) = build_swarm(&cfg, 8, mode, CipherSuite::ChaCha20Poly1305);
        let leaf = cfg.esp32_leaf_idx;
        let ack0 = reconfig(&sock, &lsk, cfg.group_id, 8, mode, leaf, (seq_idx + 1) as u16);
        assert_eq!(&ack0.tree_hash_prefix, &swarm[leaf].tree_hash()[..8]);
        println!(
            "[ESP32 BeeKEM Boot {:?}] TreeRAM={} B | FreeHeap={} B | KeyRot=#{}",
            mode, ack0.tree_ram, ack0.free_heap, ack0.key_rot
        );

        // 1. 2-Way Split: Partition A ({0..3}, includes ESP32 Leaf #3) vs Partition B ({4..7})
        let (_, op_a) = swarm[0].create_update(0x00F0, 0).unwrap();
        let flt_a = swarm[0].last_op_tx_filter();
        for &i in &[1, 2, 3] {
            swarm[i].process_op(&op_a).unwrap();
        }
        drain(&sock);
        send_chunked(&sock, &op_a, &flt_a);
        let ack_a = wait_bka9(&sock, 2000).expect("Expected op_a ACK");
        assert_eq!(ack_a.status, 1); // DECRYPTED
        assert_eq!(&ack_a.tree_hash_prefix, &swarm[leaf].tree_hash()[..8]);

        let (_, op_b) = swarm[4].create_update(0x000F, 0).unwrap();
        let flt_b = swarm[4].last_op_tx_filter();
        for &i in &[5, 6, 7] {
            swarm[i].process_op(&op_b).unwrap();
        }
        let pre_b_msg = swarm[6]
            .encrypt_group_mavlink(106, 1, &Attitude {
                time_boot_ms: 1234,
                roll: 0.1,
                pitch: 0.2,
                yaw: 0.3,
                rollspeed: 0.0,
                pitchspeed: 0.0,
                yawspeed: 0.0,
            })
            .unwrap();

        // 2. Deliver cross-partition op_b -> ESP32 enters Conflict Root + STRICT BACKWARD SECRECY!
        for &i in &[0, 1, 2, 3] {
            swarm[i].process_op(&op_b).unwrap();
        }
        for &i in &[4, 5, 6, 7] {
            swarm[i].process_op(&op_a).unwrap();
        }
        drain(&sock);
        send_chunked(&sock, &op_b, &flt_b);
        let ack_b = wait_bka9(&sock, 2000).expect("Expected op_b ACK");
        assert_eq!(ack_b.status, 2); // CROSS_PART_NO_KEY!
        assert!(ack_b.conflicted);
        assert_eq!(ack_b.num_heads, 2);
        assert_eq!(&ack_b.tree_hash_prefix, &swarm[leaf].tree_hash()[..8]);

        // Verify physical ESP32 CANNOT decrypt Partition B's pre-merge message (status=2 UNKNOWN_KEY)!
        drain(&sock);
        sock.send(&pre_b_msg).unwrap();
        let ack_sec = wait_bka9(&sock, 800).expect("Expected UNKNOWN_KEY ACK");
        assert_eq!(ack_sec.status, 2);

        // 3. Physical ESP32 ITSELF initiates the BeeKEM Merge via BK08 (absent=0, rev=0)!
        drain(&sock);
        sock.send(b"BK08\x00\x00\x00\x00").unwrap();
        let mut reasm = BeeKemReassembler::new();
        let mut buf = [0u8; 1024];
        let mut esp_merge_op = None;
        let dl = Instant::now() + Duration::from_millis(3000);
        while Instant::now() < dl && esp_merge_op.is_none() {
            if let Ok(n) = sock.recv(&mut buf) {
                if let Some(full) = reasm.feed_filtered(&buf[..n], &swarm[7]) {
                    if full.len() > 20 && &full[..4] == b"BKO1" {
                        esp_merge_op = Some(full);
                    }
                }
            }
        }
        let merge_op = esp_merge_op.expect("ESP32 must emit BKO1 Merge Op");
        for i in 0..8 {
            if i == leaf {
                continue;
            }
            let out = swarm[i].process_op(&merge_op).unwrap();
            assert!(matches!(
                out,
                ApplyOpOutcome::Applied {
                    decrypted_root: true,
                    root_conflicted: false,
                    ..
                }
            ));
        }

        // 4. Post-merge telemetry from Partition B Leaf #7 decrypts cleanly on physical ESP32!
        let post = swarm[7]
            .encrypt_group_mavlink(107, 1, &Heartbeat::new_quadrotor_active())
            .unwrap();
        drain(&sock);
        sock.send(&post).unwrap();
        let mut got_reply = false;
        let mut got_ack4 = false;
        let dl2 = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < dl2 && (!got_reply || !got_ack4) {
            if let Ok(n) = sock.recv(&mut buf) {
                if buf[0] == 0xFD {
                    if matches!(
                        swarm[7].decrypt_group_mavlink(&buf[..n]),
                        BeeKemDecryptStatus::Ok { sender_leaf: 3, .. }
                    ) {
                        got_reply = true;
                    }
                } else if let Some(a) = parse_bka9(&buf[..n]) {
                    if a.status == 1 {
                        got_ack4 = true;
                    }
                }
            }
        }
        assert!(got_reply && got_ack4, "Physical ESP32 must decrypt post-merge telemetry and reply!");

        // 5. Post-merge backward secrecy: ESP32 STILL rejects pre_b_msg!
        drain(&sock);
        sock.send(&pre_b_msg).unwrap();
        let ack_sec2 = wait_bka9(&sock, 800).expect("Expected post-merge UNKNOWN_KEY");
        assert_eq!(ack_sec2.status, 2);

        println!("[PASS] Physical ESP32-D0WD-V3 BeeKEM ({:?}) Split + Backward Secrecy + Merge VERIFIED!", mode);
    }
}
