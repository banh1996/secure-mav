//! Physical ESP32-D0WD-V3 Embedded BeeKEM Evaluation Harness (Phase 1 Classical & Phase 2 PQ-Hybrid).
//! Drives Campaigns A (Swarm Scaling N=4,8,16 across Classical & PQ-Hybrid),
//! B (2-Way Split & Merge, Backward Secrecy, ESP32-Initiated Merge across Classical & PQ-Hybrid),
//! and C (250-B Broadcast Loss Resilience 0%-15%: 1x vs 2x Jittered Repetition).

use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use rand::{Rng, SeedableRng};
use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::beekem::{
    cipher_to_u8, derive_mlkem_from_seed, derive_x25519_from_seed, hex_decode,
    packetize_beekem_filtered, BeeKemMember, BeeKemMode, BeeKemProvisioningConfig,
    BeeKemReassembler, SwarmFilterSlot,
};
use sec_mavlink::messages::standard::Heartbeat;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "secrets/beekem_swarm.json")]
    swarm_cfg: PathBuf,
    #[arg(long, default_value = "192.168.122.66:14555")]
    esp32_addr: String,
    #[arg(long, default_value = "logs/beekem_eval_phase2_pq.json")]
    out_json: PathBuf,
    #[arg(long, default_value_t = 20)]
    scaling_runs: usize,
    #[arg(long, default_value_t = 20)]
    op_runs: usize,
    #[arg(long, default_value_t = 15)]
    loss_runs: usize,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct Bka9Ack {
    status: u8,
    in_group: bool,
    num_heads: u8,
    conflicted: bool,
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

fn summarize(vals: &[f64]) -> Value {
    if vals.is_empty() {
        return Value::Null;
    }
    let n = vals.len();
    let mean = vals.iter().sum::<f64>() / n as f64;
    let sd = if n >= 2 {
        (vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt()
    } else {
        0.0
    };
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let r2 = |x: f64| (x * 100.0).round() / 100.0;
    json!({
        "n": n,
        "mean": r2(mean),
        "sd": r2(sd),
        "p50": r2(s[n / 2]),
        "min": r2(s[0]),
        "max": r2(s[n - 1]),
    })
}

fn drain(sock: &UdpSocket) {
    let _ = sock.set_nonblocking(true);
    let mut tmp = [0u8; 1024];
    while sock.recv(&mut tmp).is_ok() {}
    let _ = sock.set_nonblocking(false);
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
}

fn send_chunks(
    sock: &UdpSocket,
    frame: &[u8],
    filter: &SwarmFilterSlot,
    loss_prob: f64,
    repeats: usize,
    rng: &mut rand::rngs::StdRng,
) -> usize {
    let chunks = packetize_beekem_filtered(frame, filter);
    for r in 0..repeats {
        for (i, ch) in chunks.iter().enumerate() {
            if loss_prob <= 0.0 || rng.gen::<f64>() >= loss_prob {
                let _ = sock.send(ch);
            }
            if chunks.len() > 1 && i + 1 < chunks.len() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        if r + 1 < repeats {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
    chunks.len()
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
                CipherSuite::ChaCha20Poly1305,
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

    for _ in 0..6 {
        drain(sock);
        sock.send(&pkt).unwrap();
        if let Some(a) = wait_bka9(sock, 2000) {
            if a.status == 1 && a.lamport == 0 && a.num_heads == 1 {
                return a;
            }
        }
    }
    panic!("ESP32 failed BK00 reconfig (N={n}, mode={:?})", mode);
}

fn main() {
    let args = Args::parse();
    let cfg: BeeKemProvisioningConfig =
        serde_json::from_str(&fs::read_to_string(&args.swarm_cfg).expect("Read cfg")).unwrap();
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.connect(&args.esp32_addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();

    let mut rng = rand::rngs::StdRng::seed_from_u64(20261203);
    let mut seq = 1u16;

    println!("=== PHYSICAL ESP32-D0WD-V3 EMBEDDED BEEKEM (CLASSICAL vs PQ-HYBRID) ===");

    // Campaign A: Swarm Scaling (N = 4, 8, 16) across BOTH Classical and PQ-Hybrid
    let mut camp_a = serde_json::Map::new();
    for mode in [BeeKemMode::Classical, BeeKemMode::PqHybrid] {
        for &n in &[4usize, 8, 16] {
            let leaf = cfg.esp32_leaf_idx.min(n - 1);
            let (mut swarm, lsk) = build_swarm(&cfg, n, mode);
            let init = reconfig(&sock, &lsk, cfg.group_id, n, mode, leaf, seq);
            seq = seq.wrapping_add(1);

            let mut cpu_ms = Vec::new();
            let mut ver_ms = Vec::new();
            let mut kem_ms = Vec::new();
            let mut rtt_ms = Vec::new();
            let mut op_bytes = 0usize;
            let mut op_chunks = 0usize;

            for _ in 0..args.scaling_runs {
                let (_, op) = swarm[0].create_update(0, 0).unwrap();
                let tx_flt = swarm[0].last_op_tx_filter();
                swarm[leaf].process_op(&op).unwrap();
                op_bytes = op.len();
                let t0 = Instant::now();
                drain(&sock);
                op_chunks = send_chunks(&sock, &op, &tx_flt, 0.0, 1, &mut rng);
                if let Some(a) = wait_bka9(&sock, 2000) {
                    if a.status == 1 && a.tree_hash_prefix == swarm[leaf].tree_hash()[..8] {
                        rtt_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                        cpu_ms.push(a.total_us as f64 / 1000.0);
                        ver_ms.push(a.verify_us as f64 / 1000.0);
                        kem_ms.push(a.kem_us as f64 / 1000.0);
                    }
                }
            }
            let e = json!({
                "mode": mode.as_str(),
                "num_leaves": n,
                "tree_ram_bytes": init.tree_ram,
                "free_heap_bytes": init.free_heap,
                "op_bytes": op_bytes,
                "op_chunks": op_chunks,
                "cpu_total_ms": summarize(&cpu_ms),
                "cpu_verify_ms": summarize(&ver_ms),
                "cpu_kem_ms": summarize(&kem_ms),
                "ota_rtt_ms": summarize(&rtt_ms),
            });
            println!(
                "  [{:9} N={:2}] TreeRAM={} B | FreeHeap={} B | BKO1={} B ({} ch) | CPU={} ms (V={}, K={}) | RTT={} ms",
                mode.as_str(), n, init.tree_ram, init.free_heap, op_bytes, op_chunks,
                e["cpu_total_ms"]["mean"], e["cpu_verify_ms"]["mean"], e["cpu_kem_ms"]["mean"], e["ota_rtt_ms"]["mean"]
            );
            camp_a.insert(format!("{}_n{n}", mode.as_str()), e);
        }
    }

    // Campaign B: 2-Way Split + Backward Secrecy + ESP32-Initiated Merge (N = 8, Classical vs PQ-Hybrid)
    let mut camp_b = serde_json::Map::new();
    for mode in [BeeKemMode::Classical, BeeKemMode::PqHybrid] {
        let mut esp_merge_cpu = Vec::new();
        let mut esp_merge_bytes = 0usize;
        let mut backward_secret_ok = 0usize;
        let mut merge_converged_ok = 0usize;
        for _ in 0..args.op_runs {
            let (mut swarm, lsk) = build_swarm(&cfg, 8, mode);
            let leaf = cfg.esp32_leaf_idx;
            let _ = reconfig(&sock, &lsk, cfg.group_id, 8, mode, leaf, seq);
            seq = seq.wrapping_add(1);

            let (_, op_a) = swarm[0].create_update(0x00F0, 0).unwrap();
            let flt_a = swarm[0].last_op_tx_filter();
            let (_, op_b) = swarm[4].create_update(0x000F, 0).unwrap();
            let flt_b = swarm[4].last_op_tx_filter();
            for &i in &[1, 2, 3] { swarm[i].process_op(&op_a).unwrap(); }
            for &i in &[5, 6, 7] { swarm[i].process_op(&op_b).unwrap(); }
            let pre_b = swarm[6].encrypt_group_mavlink(106, 1, &Heartbeat::new_quadrotor_active()).unwrap();

            for &i in &[0, 1, 2, 3] { swarm[i].process_op(&op_b).unwrap(); }
            for &i in &[4, 5, 6, 7] { swarm[i].process_op(&op_a).unwrap(); }

            drain(&sock);
            send_chunks(&sock, &op_a, &flt_a, 0.0, 1, &mut rng);
            let _ = wait_bka9(&sock, 1500);
            drain(&sock);
            send_chunks(&sock, &op_b, &flt_b, 0.0, 1, &mut rng);
            let _ = wait_bka9(&sock, 1500);

            drain(&sock);
            let _ = sock.send(&pre_b);
            if let Some(a) = wait_bka9(&sock, 500) {
                if a.status == 2 {
                    backward_secret_ok += 1;
                }
            }

            drain(&sock);
            let _ = sock.send(b"BK08\x00\x00\x00\x00");
            let mut reasm = BeeKemReassembler::new();
            let mut buf = [0u8; 1024];
            let mut got_op = None;
            let mut got_ack = None;
            let dl = Instant::now() + Duration::from_millis(2500);
            while Instant::now() < dl && (got_op.is_none() || got_ack.is_none()) {
                if let Ok(n) = sock.recv(&mut buf) {
                    if let Some(a) = parse_bka9(&buf[..n]) {
                        got_ack = Some(a);
                    } else if let Some(full) = reasm.feed_filtered(&buf[..n], &swarm[7]) {
                        if full.len() > 20 && &full[..4] == b"BKO1" {
                            got_op = Some(full);
                        }
                    }
                }
            }
            if let (Some(op), Some(ack)) = (got_op, got_ack) {
                esp_merge_bytes = op.len();
                esp_merge_cpu.push(ack.total_us as f64 / 1000.0);
                if swarm[7].process_op(&op).is_ok() && ack.num_heads == 1 && !ack.conflicted {
                    merge_converged_ok += 1;
                }
            }
        }
        println!(
            "  [{:9} Split+ESP32 Merge] BackwardSecret={}/{} | Converged={}/{} | MergeOp={} B | ESP32 CreateCPU={} ms",
            mode.as_str(), backward_secret_ok, args.op_runs, merge_converged_ok, args.op_runs,
            esp_merge_bytes, summarize(&esp_merge_cpu)["mean"]
        );
        camp_b.insert(
            mode.as_str().to_string(),
            json!({
                "runs": args.op_runs,
                "backward_secret_ok": backward_secret_ok,
                "merge_converged_ok": merge_converged_ok,
                "esp32_merge_op_bytes": esp_merge_bytes,
                "esp32_create_merge_cpu_ms": summarize(&esp_merge_cpu),
            }),
        );
    }

    // Campaign C: 250-B Broadcast Loss Resilience (PQ-Hybrid, 1x vs 2x Jittered Repetition)
    let mut camp_c = serde_json::Map::new();
    for &loss_pct in &[0.0f64, 5.0, 10.0, 15.0] {
        let lp = loss_pct / 100.0;
        let mut rep1_ok = 0usize;
        let mut rep2_ok = 0usize;
        for rep in [1usize, 2] {
            let (mut swarm, lsk) = build_swarm(&cfg, 8, BeeKemMode::PqHybrid);
            let leaf = cfg.esp32_leaf_idx;
            let _ = reconfig(&sock, &lsk, cfg.group_id, 8, BeeKemMode::PqHybrid, leaf, seq);
            seq = seq.wrapping_add(1);
            for _ in 0..args.loss_runs {
                let (_, op) = swarm[0].create_update(0, 0).unwrap();
                let tx_flt = swarm[0].last_op_tx_filter();
                drain(&sock);
                send_chunks(&sock, &op, &tx_flt, lp, rep, &mut rng);
                if let Some(a) = wait_bka9(&sock, 1200) {
                    if a.status == 1 || a.status == 5 {
                        if rep == 1 { rep1_ok += 1; } else { rep2_ok += 1; }
                    }
                }
                if swarm[leaf].process_op(&op).is_ok() {
                    send_chunks(&sock, &op, &tx_flt, 0.0, 1, &mut rng);
                    let _ = wait_bka9(&sock, 800);
                }
            }
        }
        println!(
            "  [PQ Broadcast Loss {:2}%] 1x TX: {}/{} | 2x Jittered TX: {}/{}",
            loss_pct as u32, rep1_ok, args.loss_runs, rep2_ok, args.loss_runs
        );
        camp_c.insert(
            format!("{}pct", loss_pct as u32),
            json!({
                "rep1_ok": rep1_ok,
                "rep2_ok": rep2_ok,
                "runs": args.loss_runs,
            }),
        );
    }

    // Campaign D: Co-Channel group_id Collision & Fast-Reject L2 HMAC Gate on Physical ESP32
    let (mut swarm_d, lsk_d) = build_swarm(&cfg, 8, BeeKemMode::PqHybrid);
    let leaf_d = cfg.esp32_leaf_idx;
    let _ = reconfig(&sock, &lsk_d, cfg.group_id, 8, BeeKemMode::PqHybrid, leaf_d, seq);
    let mut bkb1_reject_us = Vec::new();
    let mut bkn1_reject_us = Vec::new();
    let mut forged_b = swarm_d[0].create_beacon(0x00FF);
    let blen = forged_b.len();
    forged_b[blen - 1] ^= 0x5A; // Same wire_gid, corrupted 32-bit HMAC tag
    for _ in 0..50 {
        drain(&sock);
        let _ = sock.send(&forged_b);
        if let Some(a) = wait_bka9(&sock, 500) {
            if a.status == 0 && a.total_us > 0 {
                bkb1_reject_us.push(a.total_us as f64);
            }
        }
    }
    let mut forged_nack = [0u8; 20];
    forged_nack[0..4].copy_from_slice(b"BKN1");
    forged_nack[4..6].copy_from_slice(&swarm_d[0].current_wire_gid().to_be_bytes());
    forged_nack[6] = 0x42;
    forged_nack[7] = 22;
    forged_nack[8..16].copy_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_be_bytes());
    forged_nack[16..20].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    for _ in 0..50 {
        drain(&sock);
        let _ = sock.send(&forged_nack);
        if let Some(a) = wait_bka9(&sock, 500) {
            if a.status == 0 && a.total_us > 0 {
                bkn1_reject_us.push(a.total_us as f64);
            }
        }
    }
    // Mid-reassembly hijacking resistance on physical ESP32:
    let (_, op_d) = swarm_d[0].create_update(0, 0).unwrap();
    let tx_flt_d = swarm_d[0].last_op_tx_filter();
    swarm_d[leaf_d].process_op(&op_d).unwrap();
    let chunks_d = packetize_beekem_filtered(&op_d, &tx_flt_d);
    let mut bad_chunk = chunks_d[0].clone();
    bad_chunk[8] ^= 0xFF; // Identical wire_gid, wrong HMAC
    let mid = chunks_d.len() / 2;
    drain(&sock);
    for ch in &chunks_d[..mid] {
        let _ = sock.send(ch);
        std::thread::sleep(Duration::from_millis(2));
    }
    for _ in 0..10 {
        let _ = sock.send(&bad_chunk);
        std::thread::sleep(Duration::from_millis(2));
    }
    for ch in &chunks_d[mid..] {
        let _ = sock.send(ch);
        std::thread::sleep(Duration::from_millis(2));
    }
    let hijack_survived = wait_bka9(&sock, 2000)
        .map(|a| a.status == 1 && a.tree_hash_prefix == swarm_d[leaf_d].tree_hash()[..8])
        .unwrap_or(false);
    let camp_d = json!({
        "bkb1_colliding_wire_gid_fast_reject_us": summarize(&bkb1_reject_us),
        "bkn1_colliding_wire_gid_fast_reject_us": summarize(&bkn1_reject_us),
        "mid_reassembly_hijack_survived": hijack_survived,
    });
    println!(
        "  [Co-Channel Fast-Reject] BKB1={}/50 ({} us) | BKN1={}/50 ({} us) | HijackSurvived={}",
        bkb1_reject_us.len(), camp_d["bkb1_colliding_wire_gid_fast_reject_us"]["mean"],
        bkn1_reject_us.len(), camp_d["bkn1_colliding_wire_gid_fast_reject_us"]["mean"],
        hijack_survived
    );

    let report = json!({
        "protocol": "Embedded PQ-BeeKEM (ML-KEM-512 + X25519 + Dual-Tier ML-DSA-44/PQ-HMAC, Seed-Only RAM, Rolling wire_gid + HMAC Gate)",
        "campaign_a_scaling": camp_a,
        "campaign_b_split_merge": camp_b,
        "campaign_c_pq_broadcast_loss": camp_c,
        "campaign_d_cochannel_fast_reject": camp_d,
    });
    if let Some(p) = args.out_json.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&args.out_json, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!("[OK] Saved BeeKEM evaluation dataset to {}", args.out_json.display());
}
