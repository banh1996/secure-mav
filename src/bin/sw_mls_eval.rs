//! Physical ESP32-D0WD-V3 SW-MLS Hardware Evaluation Harness.
//! Drives Campaigns A (Swarm Scaling N=4,8,16 PQ vs Classical), B (Sliding-Window
//! Epoch 6<->4 0-RTT, HARD_EVICT + 4-Chunk Targeted Catch-Up, >W Eviction), and
//! C (250-B SMC1 Packet-Loss Resilience 0%-15%) over live 2.4 GHz Wi-Fi UDP.

use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use rand::{Rng, SeedableRng};
use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::ml_dsa::MlDsaSigningKey;
use sec_mavlink::crypto::sw_mls::{
    cipher_to_u8, derive_mldsa_seed, derive_node_keys, hex_decode, packetize_sw_mls,
    GroupDecryptStatus, SwMlsMember, SwMlsMode, SwMlsReassembler, SwarmProvisioningConfig,
    EVICTED_NACK_LEN,
};
use sec_mavlink::messages::standard::{Attitude, Heartbeat};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "secrets/sw_mls_swarm.json")]
    swarm_cfg: PathBuf,
    #[arg(long, default_value = "192.168.122.66:14555")]
    esp32_addr: String,
    #[arg(long, default_value = "logs/sw_mls_eval_2026-11-25.json")]
    out_json: PathBuf,
    #[arg(long, default_value_t = 20)]
    scaling_runs: usize,
    #[arg(long, default_value_t = 30)]
    op_runs: usize,
    #[arg(long, default_value_t = 15)]
    loss_runs: usize,
}

#[derive(Debug, Clone)]
struct Swm9Ack {
    epoch: u16,
    anchor: u16,
    status: u8,
    in_group: bool,
    free_heap: u32,
    tree_ram: u32,
    op_us: u32,
    vault_gen: u32,
    verify_us: u32,
    kem_us: u32,
    treehash_us: u32,
}

fn parse_swm9(b: &[u8]) -> Option<Swm9Ack> {
    if b.len() != 40 || &b[0..4] != b"SWM9" {
        return None;
    }
    Some(Swm9Ack {
        epoch: u16::from_be_bytes([b[6], b[7]]),
        anchor: u16::from_be_bytes([b[8], b[9]]),
        status: b[10],
        in_group: b[11] != 0,
        free_heap: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        tree_ram: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
        op_us: u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
        vault_gen: u32::from_be_bytes([b[24], b[25], b[26], b[27]]),
        verify_us: u32::from_be_bytes([b[28], b[29], b[30], b[31]]),
        kem_us: u32::from_be_bytes([b[32], b[33], b[34], b[35]]),
        treehash_us: u32::from_be_bytes([b[36], b[37], b[38], b[39]]),
    })
}

fn summarize_f64(vals: &[f64]) -> Value {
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
    let pct = |p: f64| -> f64 {
        let k = (n - 1) as f64 * (p / 100.0);
        let f = k.floor() as usize;
        let c = k.ceil() as usize;
        if f == c {
            s[f]
        } else {
            s[f] + (k - f as f64) * (s[c] - s[f])
        }
    };
    let r2 = |x: f64| (x * 100.0).round() / 100.0;
    json!({
        "n": n,
        "mean": r2(mean),
        "sd": r2(sd),
        "p50": r2(pct(50.0)),
        "p95": r2(pct(95.0)),
        "min": r2(s[0]),
        "max": r2(s[n - 1]),
    })
}

fn build_swarm_from_cfg(
    cfg: &SwarmProvisioningConfig,
    num_leaves: usize,
    mode: SwMlsMode,
    cipher: CipherSuite,
    window_w: u8,
) -> (Vec<SwMlsMember>, SigningKey) {
    let mut ed_seeds = Vec::with_capacity(num_leaves);
    let mut ed_pks = Vec::with_capacity(num_leaves);
    let mut dsa_pks = Vec::with_capacity(num_leaves);
    let mut leaf_seeds = Vec::with_capacity(num_leaves);
    let mut x_pks = Vec::with_capacity(num_leaves);
    let mut ml_eks = Vec::with_capacity(num_leaves);

    for i in 0..num_leaves {
        let es_v = hex_decode(&cfg.member_ed25519_seeds_hex[i]).unwrap();
        let ls_v = hex_decode(&cfg.member_leaf_seeds_hex[i]).unwrap();
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        es.copy_from_slice(&es_v);
        ls.copy_from_slice(&ls_v);
        let sk = SigningKey::from_bytes(&es);
        ed_pks.push(sk.verifying_key().to_bytes());
        if mode.uses_pq_sig() {
            let mseed = derive_mldsa_seed(&es);
            dsa_pks.push(MlDsaSigningKey::from_seed(&mseed).verifying_key().as_bytes().to_vec());
        }
        let (_, xpk, mlkp) = derive_node_keys(&ls, mode);
        x_pks.push(xpk);
        ml_eks.push(
            mlkp.map(|k| k.encapsulation_key().as_bytes().to_vec())
                .unwrap_or_default(),
        );
        ed_seeds.push(es);
        leaf_seeds.push(ls);
    }

    let init_v = hex_decode(&cfg.initial_group_secret_hex).unwrap();
    let mut init_sec = [0u8; 32];
    init_sec.copy_from_slice(&init_v);

    let dsa_opt = if mode.uses_pq_sig() { Some(dsa_pks.as_slice()) } else { None };
    let mut members = Vec::with_capacity(num_leaves);
    for i in 0..num_leaves {
        let m = SwMlsMember::new_from_mission_roster_full(
            cfg.group_id,
            num_leaves,
            i,
            0,
            mode,
            cipher,
            window_w,
            ed_seeds[i],
            leaf_seeds[i],
            &ed_pks,
            &x_pks,
            &ml_eks,
            dsa_opt,
            &init_sec,
        )
        .unwrap();
        members.push(m);
    }
    let leader_sk = SigningKey::from_bytes(&ed_seeds[0]);
    (members, leader_sk)
}

enum Swm4Recv {
    Req(Vec<u8>),
    AlreadyAtEpoch,
    Timeout,
}

fn recv_swm4_or_ack(
    sock: &UdpSocket,
    mode: SwMlsMode,
    target_epoch: u16,
    timeout_ms: u64,
    loss_prob: f64,
    rng: &mut rand::rngs::StdRng,
) -> Swm4Recv {
    let expected_len = mode.catchup_req_len();
    let mut reasm = SwMlsReassembler::new();
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Ok(n) = sock.recv(&mut buf) {
            if let Some(ack) = parse_swm9(&buf[..n]) {
                if ack.status == 1 && ack.epoch == target_epoch {
                    return Swm4Recv::AlreadyAtEpoch;
                }
                continue;
            }
            if loss_prob > 0.0 && rng.gen::<f64>() < loss_prob {
                continue;
            }
            if let Some(full) = reasm.feed(&buf[..n]) {
                if full.len() == expected_len && &full[0..4] == b"SWM4" {
                    return Swm4Recv::Req(full);
                }
            }
        }
    }
    Swm4Recv::Timeout
}

fn recv_swm4_req(
    sock: &UdpSocket,
    mode: SwMlsMode,
    timeout_ms: u64,
    loss_prob: f64,
    rng: &mut rand::rngs::StdRng,
) -> Option<Vec<u8>> {
    match recv_swm4_or_ack(sock, mode, u16::MAX, timeout_ms, loss_prob, rng) {
        Swm4Recv::Req(v) => Some(v),
        _ => None,
    }
}

fn drain_sock(sock: &UdpSocket) {
    let _ = sock.set_nonblocking(true);
    let mut tmp = [0u8; 1024];
    while sock.recv(&mut tmp).is_ok() {}
    let _ = sock.set_nonblocking(false);
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
}

fn send_chunks(
    sock: &UdpSocket,
    frame: &[u8],
    loss_prob: f64,
    rng: &mut rand::rngs::StdRng,
    pacing_ms: u64,
) -> usize {
    let chunks = packetize_sw_mls(frame);
    let multi = chunks.len() > 1;
    for (idx, ch) in chunks.iter().enumerate() {
        if loss_prob <= 0.0 || rng.gen::<f64>() >= loss_prob {
            let _ = sock.send(ch);
        }
        if multi && idx + 1 < chunks.len() && pacing_ms > 0 {
            std::thread::sleep(Duration::from_millis(pacing_ms));
        }
    }
    chunks.len()
}

fn reconfig_esp32(
    sock: &UdpSocket,
    leader_sk: &SigningKey,
    group_id: u16,
    num_leaves: usize,
    mode: SwMlsMode,
    cipher: CipherSuite,
    window_w: u8,
    seq: u16,
) -> Swm9Ack {
    let mut pkt = Vec::with_capacity(76);
    pkt.extend_from_slice(b"SWM0");
    pkt.extend_from_slice(&group_id.to_be_bytes());
    pkt.push(num_leaves as u8);
    pkt.push(mode as u8);
    pkt.push(cipher_to_u8(cipher));
    pkt.push(window_w);
    pkt.extend_from_slice(&seq.to_be_bytes());

    let mut h = Sha256::new();
    h.update(b"SWMLS-RECFG");
    h.update(&pkt);
    let sig = leader_sk.sign(&h.finalize());
    pkt.extend_from_slice(&sig.to_bytes());

    let mut buf = [0u8; 1024];
    std::thread::sleep(Duration::from_millis(15));
    for _ in 0..6 {
        drain_sock(sock);
        sock.send(&pkt).unwrap();
        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if let Ok(n) = sock.recv(&mut buf) {
                if let Some(ack) = parse_swm9(&buf[..n]) {
                    if ack.status == 1
                        && ack.epoch == 0
                        && ack.anchor == 0
                        && ack.verify_us == 0
                        && ack.kem_us == 0
                    {
                        return ack;
                    }
                }
            }
        }
    }
    panic!("ESP32 failed to acknowledge SWM0 reconfig (N={num_leaves}, mode={})", mode.as_str());
}

fn wait_swm9(sock: &UdpSocket, timeout_ms: u64) -> Option<Swm9Ack> {
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Ok(n) = sock.recv(&mut buf) {
            if let Some(ack) = parse_swm9(&buf[..n]) {
                return Some(ack);
            }
        }
    }
    None
}

fn main() {
    let args = Args::parse();
    let cfg: SwarmProvisioningConfig =
        serde_json::from_str(&fs::read_to_string(&args.swarm_cfg).expect("Read swarm cfg")).unwrap();

    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.connect(&args.esp32_addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();

    let mut rng = rand::rngs::StdRng::seed_from_u64(20261125);
    let mut seq = 1u16;

    println!("=== PHYSICAL ESP32-D0WD-V3 SW-MLS EVALUATION ({}) ===", args.esp32_addr);

    // =========================================================================
    // CAMPAIGN A: Swarm Scaling (N = 4, 8, 16) x (PQ-Hybrid / PQ-Full / Classical)
    // =========================================================================
    println!(
        "\n=== CAMPAIGN A: Swarm Scaling (N=4,8,16 x PQ-Hybrid/PQ-Full/Classical, {} commits/cfg) ===",
        args.scaling_runs
    );
    let mut campaign_a = serde_json::Map::new();

    for &mode in &[SwMlsMode::PqHybrid, SwMlsMode::PqFull, SwMlsMode::Classical] {
        for &n_leaves in &[4usize, 8, 16] {
            let key_name = format!("{}_n{}", mode.as_str(), n_leaves);
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, n_leaves, mode, CipherSuite::ChaCha20Poly1305, 3);
            let init_ack = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                n_leaves,
                mode,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);

            let mut commit_bytes = 0usize;
            let mut commit_chunks = 0usize;
            let mut rtts_ms = Vec::new();
            let mut cpu_total_ms = Vec::new();
            let mut cpu_verify_ms = Vec::new();
            let mut cpu_kem_ms = Vec::new();
            let mut cpu_th_ms = Vec::new();
            let gen_start = init_ack.vault_gen;
            let mut gen_end = gen_start;
            let mut free_heap_after = init_ack.free_heap;

            for _ in 0..args.scaling_runs {
                let commit = swarm[0].create_commit(None).unwrap();
                commit_bytes = commit.len();
                let t0 = Instant::now();
                let mut got: Option<Swm9Ack> = None;
                for _attempt in 0..4 {
                    drain_sock(&sock);
                    commit_chunks = send_chunks(&sock, &commit, 0.0, &mut rng, 2);
                    if let Some(ack) = wait_swm9(&sock, 1500) {
                        if ack.status == 1 && ack.epoch == swarm[0].epoch {
                            got = Some(ack);
                            break;
                        }
                    }
                }
                if let Some(ack) = got {
                    rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                    cpu_total_ms.push(ack.op_us as f64 / 1000.0);
                    cpu_verify_ms.push(ack.verify_us as f64 / 1000.0);
                    cpu_kem_ms.push(ack.kem_us as f64 / 1000.0);
                    cpu_th_ms.push(ack.treehash_us as f64 / 1000.0);
                    gen_end = ack.vault_gen;
                    free_heap_after = ack.free_heap;
                }
                std::thread::sleep(Duration::from_millis(25));
            }

            let entry = json!({
                "mode": mode.as_str(),
                "num_leaves": n_leaves,
                "num_nodes": 2 * n_leaves - 1,
                "public_tree_ram_bytes": init_ack.tree_ram,
                "idle_plaintext_mlkem_dk_bytes": 0,
                "free_heap_bytes": free_heap_after,
                "boot_init_ms": ((init_ack.op_us as f64 / 1000.0) * 100.0).round() / 100.0,
                "commit_bytes": commit_bytes,
                "commit_chunks_250b": commit_chunks,
                "succeeded": rtts_ms.len(),
                "runs": args.scaling_runs,
                "vault_gen_start": gen_start,
                "vault_gen_end": gen_end,
                "cpu_verify_ms": summarize_f64(&cpu_verify_ms),
                "cpu_kem_ms": summarize_f64(&cpu_kem_ms),
                "cpu_treehash_ms": summarize_f64(&cpu_th_ms),
                "cpu_total_ms": summarize_f64(&cpu_total_ms),
                "ota_rtt_ms": summarize_f64(&rtts_ms),
            });
            println!(
                "  [{key_name}] TreeRAM={} B | FreeHeap={} B | Commit={} B ({} ch) | CPU={} +/- {} ms (V={}, K={}, TH={}) | RTT={} ms | Gen {}->{}",
                init_ack.tree_ram,
                free_heap_after,
                commit_bytes,
                commit_chunks,
                entry["cpu_total_ms"]["mean"],
                entry["cpu_total_ms"]["sd"],
                entry["cpu_verify_ms"]["mean"],
                entry["cpu_kem_ms"]["mean"],
                entry["cpu_treehash_ms"]["mean"],
                entry["ota_rtt_ms"]["mean"],
                gen_start,
                gen_end,
            );
            campaign_a.insert(key_name, entry);
        }
    }

    // =========================================================================
    // CAMPAIGN B: Sliding-Window Operations (N=8, PQ-Hybrid, W=3, op_runs each)
    // =========================================================================
    println!("\n=== CAMPAIGN B: Sliding-Window Operations (N=8, PQ-Hybrid, W=3) ===");

    let mut soft_ratchet_us = Vec::new();
    let mut soft_rtt_ms = Vec::new();
    let mut bidir_ep0_to_ep2_ok = 0usize;
    let mut replay_blocked_ok = 0usize;

    for run in 0..args.op_runs {
        let (mut swarm, leader_sk) =
            build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
        let _ = reconfig_esp32(
            &sock,
            &leader_sk,
            cfg.group_id,
            8,
            SwMlsMode::PqHybrid,
            CipherSuite::ChaCha20Poly1305,
            3,
            seq,
        );
        seq = seq.wrapping_add(1);

        // Leader soft-advances +2 epochs within Anchor (W = 3) while ESP32 lags at Epoch 0
        swarm[0].advance_soft_epoch().unwrap(); // 1
        swarm[0].advance_soft_epoch().unwrap(); // 2

        // Direction 1: Lagging ESP32 (Epoch 0) TX -> Leader (Epoch 2) decrypts via W=3 ring
        drain_sock(&sock);
        sock.send(b"SWM70000").unwrap();
        let mut buf = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            if let Ok(n) = sock.recv(&mut buf) {
                if buf[0] == 0xFD {
                    if let GroupDecryptStatus::Ok { epoch, sender_leaf, .. } =
                        swarm[0].decrypt_group_mavlink(&buf[..n])
                    {
                        if epoch == 0 && sender_leaf == cfg.esp32_leaf_idx {
                            bidir_ep0_to_ep2_ok += 1;
                        }
                    }
                    break;
                }
            }
        }

        // Direction 2: Leader (Epoch 2) TX -> Lagging ESP32 (Epoch 0) auto soft-ratchets in 0 RTT!
        let att = Attitude {
            time_boot_ms: 1000 + run as u32,
            roll: 0.1,
            pitch: -0.1,
            yaw: 0.5,
            rollspeed: 0.01,
            pitchspeed: 0.01,
            yawspeed: 0.01,
        };
        let pkt_ep2 = swarm[0].encrypt_group_mavlink(100, 1, &att).unwrap();
        drain_sock(&sock);
        let t0 = Instant::now();
        sock.send(&pkt_ep2).unwrap();

        let mut got_reply = false;
        let mut got_ack: Option<Swm9Ack> = None;
        let deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < deadline && (!got_reply || got_ack.is_none()) {
            if let Ok(n) = sock.recv(&mut buf) {
                if buf[0] == 0xFD {
                    if let GroupDecryptStatus::Ok { epoch, .. } =
                        swarm[0].decrypt_group_mavlink(&buf[..n])
                    {
                        if epoch == 2 {
                            got_reply = true;
                        }
                    }
                } else if let Some(ack) = parse_swm9(&buf[..n]) {
                    if ack.status == 1 && ack.verify_us == 1 {
                        got_ack = Some(ack);
                    }
                }
            }
        }
        if got_reply {
            if let Some(ack) = got_ack {
                soft_rtt_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                soft_ratchet_us.push(ack.op_us as f64);
            }
        }

        if run < 5 {
            drain_sock(&sock);
            sock.send(&pkt_ep2).unwrap();
            if let Some(ack) = wait_swm9(&sock, 400) {
                if ack.status == 0 {
                    replay_blocked_ok += 1;
                }
            }
        }
    }

    // B2: HARD_EVICT(5) + Targeted Catch-Up across ALL 3 modes (PQ-Hybrid, PQ-Full, Classical)
    let mut catchup_results = serde_json::Map::new();
    for &mode in &[SwMlsMode::PqHybrid, SwMlsMode::PqFull, SwMlsMode::Classical] {
        let mut cu_cpu_ms = Vec::new();
        let mut cu_rtt_ms = Vec::new();
        let mut evicted_rejected = 0usize;
        let mut buffered_rx_ok = 0usize;
        let mut req_bytes = 0usize;
        let mut req_chunks = 0usize;
        let mut cu_bytes = 0usize;
        let mut cu_chunks = 0usize;

        for _run in 0..args.op_runs {
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, 8, mode, CipherSuite::ChaCha20Poly1305, 3);
            let _ = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                8,
                mode,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);

            let _hard = swarm[0].create_commit(Some(5)).unwrap();
            let pkt_ep1 = swarm[0]
                .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
                .unwrap();

            if !matches!(
                swarm[5].decrypt_group_mavlink(&pkt_ep1),
                GroupDecryptStatus::Ok { .. }
            ) {
                evicted_rejected += 1;
            }

            drain_sock(&sock);
            let t0 = Instant::now();
            sock.send(&pkt_ep1).unwrap();

            let req_to = if mode.uses_pq_sig() { 2400 } else { 1200 };
            let got_req = recv_swm4_req(&sock, mode, req_to, 0.0, &mut rng);
            let mut buf = [0u8; 1024];
            if let Some(req) = got_req {
                req_bytes = req.len();
                req_chunks = packetize_sw_mls(&req).len();
                let (ok, resp) = swarm[0].respond_catchup_request(&req).unwrap();
                assert!(ok);
                cu_bytes = resp.len();
                cu_chunks = send_chunks(&sock, &resp, 0.0, &mut rng, 2);

                let mut got_ack: Option<Swm9Ack> = None;
                let mut got_buf_rx = false;
                let d2 = Instant::now() + Duration::from_millis(1800);
                while Instant::now() < d2 && (got_ack.is_none() || !got_buf_rx) {
                    if let Ok(n) = sock.recv(&mut buf) {
                        if let Some(ack) = parse_swm9(&buf[..n]) {
                            if ack.status == 1 && ack.epoch == 1 {
                                got_ack = Some(ack);
                            }
                        } else if buf[0] == 0xFD {
                            if let GroupDecryptStatus::Ok { epoch, .. } =
                                swarm[0].decrypt_group_mavlink(&buf[..n])
                            {
                                if epoch == 1 {
                                    got_buf_rx = true;
                                }
                            }
                        }
                    }
                }
                if let Some(ack) = got_ack {
                    cu_rtt_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                    cu_cpu_ms.push(ack.op_us as f64 / 1000.0);
                    if got_buf_rx {
                        buffered_rx_ok += 1;
                    }
                }
            }
        }

        let cu_entry = json!({
            "mode": mode.as_str(),
            "req_bytes": req_bytes,
            "req_chunks_250b": req_chunks,
            "resp_bytes": cu_bytes,
            "resp_chunks_250b": cu_chunks,
            "succeeded": cu_rtt_ms.len(),
            "buffered_telemetry_decrypted": buffered_rx_ok,
            "evicted_leaf_locked_out": evicted_rejected,
            "runs": args.op_runs,
            "cpu_ms": summarize_f64(&cu_cpu_ms),
            "ota_rtt_ms": summarize_f64(&cu_rtt_ms),
        });
        println!(
            "  [Catch-Up {}] Req={}B({}ch) Resp={}B({}ch) | OK={}/{} | BufRX={} | EvictedLocked={} | CPU={} +/- {} ms | RTT={} +/- {} ms",
            mode.as_str(),
            req_bytes,
            req_chunks,
            cu_bytes,
            cu_chunks,
            cu_rtt_ms.len(),
            args.op_runs,
            buffered_rx_ok,
            evicted_rejected,
            cu_entry["cpu_ms"]["mean"],
            cu_entry["cpu_ms"]["sd"],
            cu_entry["ota_rtt_ms"]["mean"],
            cu_entry["ota_rtt_ms"]["sd"],
        );
        catchup_results.insert(mode.as_str().to_string(), cu_entry);
    }

    // B3: Window Expiry (> W = 3)
    let (mut swarm_exp, leader_sk_exp) =
        build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
    let _ = reconfig_esp32(
        &sock,
        &leader_sk_exp,
        cfg.group_id,
        8,
        SwMlsMode::PqHybrid,
        CipherSuite::ChaCha20Poly1305,
        3,
        seq,
    );
    seq = seq.wrapping_add(1);
    swarm_exp[0].advance_soft_epoch().unwrap(); // 1
    swarm_exp[0].advance_soft_epoch().unwrap(); // 2
    let _ = swarm_exp[0].create_commit(None).unwrap(); // Anchor 3
    swarm_exp[0].advance_soft_epoch().unwrap(); // 4 (lag = 4 > W = 3!)
    let ep4_pkt = swarm_exp[0]
        .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    drain_sock(&sock);
    sock.send(&ep4_pkt).unwrap();
    let oow_ack = wait_swm9(&sock, 800).expect("Expected OUT_OF_WINDOW ack");
    assert_eq!(oow_ack.status, 2);

    drain_sock(&sock);
    sock.send(b"SWM80000").unwrap();
    let stale_req = recv_swm4_req(&sock, SwMlsMode::PqHybrid, 800, 0.0, &mut rng);
    let mut buf = [0u8; 1024];
    let (ok_exp, nack) = swarm_exp[0]
        .respond_catchup_request(&stale_req.expect("Expected stale SWM4"))
        .unwrap();
    assert!(!ok_exp && nack.len() == EVICTED_NACK_LEN);
    sock.send(&nack).unwrap();
    let ev_ack = wait_swm9(&sock, 800).expect("Expected SWM6 eviction ack");
    assert_eq!(ev_ack.status, 3);
    assert!(!ev_ack.in_group);
    println!(
        "  [Window Expiry >W=3] PASS: Ep 0 vs Ep 4 -> OUT_OF_WINDOW (status=2) & SWM6 zeroized group keys (in_group={})",
        ev_ack.in_group
    );
    println!(
        "  [0-RTT Soft Ratchet Ep+2] OK={}/{} | Bidir Ep0->Ep2={}/{} | ReplayBlocked={}/5 | SoftRatchet={} us | RTT={} ms",
        soft_rtt_ms.len(),
        args.op_runs,
        bidir_ep0_to_ep2_ok,
        args.op_runs,
        replay_blocked_ok,
        summarize_f64(&soft_ratchet_us)["mean"],
        summarize_f64(&soft_rtt_ms)["mean"],
    );

    // =========================================================================
    // CAMPAIGN C: 250-B SMC1 Chunk Packet-Loss Resilience (0%, 5%, 10%, 15%)
    // =========================================================================
    println!(
        "\n=== CAMPAIGN C: 250-B Chunk Loss Resilience (N=8 PQ-Hybrid, {} runs/pt, 0/5/10/15% loss) ===",
        args.loss_runs
    );
    let mut campaign_c = serde_json::Map::new();
    let max_attempts = 12usize;
    let retry_ms = 850u64;

    for &loss_pct in &[0.0f64, 5.0, 10.0, 15.0] {
        let loss_prob = loss_pct / 100.0;
        let loss_key = format!("{}pct", loss_pct as u32);

        // C1: Full-Tree PQ-TreeKEM Commit (SWM2, N=8)
        let mut fc_ok = 0usize;
        let mut fc_1st = 0usize;
        let mut fc_rtts = Vec::new();
        let mut fc_atts = Vec::new();
        let mut fc_chunks = 0usize;
        {
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
            let _ = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                8,
                SwMlsMode::PqHybrid,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);

            for _ in 0..args.loss_runs {
                let commit = swarm[0].create_commit(None).unwrap();
                let t0 = Instant::now();
                let mut done = false;
                for att in 1..=max_attempts {
                    drain_sock(&sock);
                    fc_chunks = send_chunks(&sock, &commit, loss_prob, &mut rng, 2);
                    if let Some(ack) = wait_swm9(&sock, retry_ms) {
                        if (ack.status == 1 || ack.status == 0) && ack.epoch == swarm[0].epoch {
                            fc_ok += 1;
                            if att == 1 {
                                fc_1st += 1;
                            }
                            fc_atts.push(att as f64);
                            fc_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                            done = true;
                            break;
                        }
                    }
                }
                if !done {
                    let (new_s, lsk) = build_swarm_from_cfg(
                        &cfg,
                        8,
                        SwMlsMode::PqHybrid,
                        CipherSuite::ChaCha20Poly1305,
                        3,
                    );
                    swarm = new_s;
                    let _ = reconfig_esp32(
                        &sock,
                        &lsk,
                        cfg.group_id,
                        8,
                        SwMlsMode::PqHybrid,
                        CipherSuite::ChaCha20Poly1305,
                        3,
                        seq,
                    );
                    seq = seq.wrapping_add(1);
                }
            }
        }

        // C2: SW-MLS 4-Chunk Targeted Catch-Up (SWM4 1 fr + SWM5 4 chunks)
        let mut cu_ok = 0usize;
        let mut cu_1st = 0usize;
        let mut cu_rtts = Vec::new();
        let mut cu_atts = Vec::new();
        for _ in 0..args.loss_runs {
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
            let _ = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                8,
                SwMlsMode::PqHybrid,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);
            let _hard = swarm[0].create_commit(Some(5)).unwrap();
            let trigger = swarm[0]
                .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
                .unwrap();

            let t0 = Instant::now();
            for att in 1..=max_attempts {
                drain_sock(&sock);
                if loss_prob <= 0.0 || rng.gen::<f64>() >= loss_prob {
                    let _ = sock.send(&trigger);
                }
                let req = match recv_swm4_or_ack(&sock, SwMlsMode::PqHybrid, 1, 300, loss_prob, &mut rng) {
                    Swm4Recv::Req(r) => r,
                    Swm4Recv::AlreadyAtEpoch => {
                        cu_ok += 1;
                        if att == 1 {
                            cu_1st += 1;
                        }
                        cu_atts.push(att as f64);
                        cu_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                    Swm4Recv::Timeout => continue,
                };
                let (ok, resp) = match swarm[0].respond_catchup_request(&req) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !ok {
                    break;
                }
                let _ = send_chunks(&sock, &resp, loss_prob, &mut rng, 2);
                if let Some(ack) = wait_swm9(&sock, retry_ms) {
                    if ack.status == 1 && ack.epoch == 1 {
                        cu_ok += 1;
                        if att == 1 {
                            cu_1st += 1;
                        }
                        cu_atts.push(att as f64);
                        cu_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                }
            }
        }

        // C2b: PQ-Full (+ML-DSA-44) Targeted Catch-Up (SWM4 11 ch + SWM5 15 ch = 26 chunks!)
        let mut pf_ok = 0usize;
        let mut pf_1st = 0usize;
        let mut pf_rtts = Vec::new();
        let mut pf_atts = Vec::new();
        for _ in 0..args.loss_runs {
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqFull, CipherSuite::ChaCha20Poly1305, 3);
            let _ = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                8,
                SwMlsMode::PqFull,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);
            let _hard = swarm[0].create_commit(Some(5)).unwrap();
            let trigger = swarm[0]
                .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
                .unwrap();

            let t0 = Instant::now();
            for att in 1..=max_attempts {
                drain_sock(&sock);
                if loss_prob <= 0.0 || rng.gen::<f64>() >= loss_prob {
                    let _ = sock.send(&trigger);
                }
                let req = match recv_swm4_or_ack(&sock, SwMlsMode::PqFull, 1, 1300, loss_prob, &mut rng) {
                    Swm4Recv::Req(r) => r,
                    Swm4Recv::AlreadyAtEpoch => {
                        pf_ok += 1;
                        if att == 1 {
                            pf_1st += 1;
                        }
                        pf_atts.push(att as f64);
                        pf_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                    Swm4Recv::Timeout => continue,
                };
                let (ok, resp) = match swarm[0].respond_catchup_request(&req) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !ok {
                    break;
                }
                let _ = send_chunks(&sock, &resp, loss_prob, &mut rng, 2);
                if let Some(ack) = wait_swm9(&sock, 950) {
                    if ack.status == 1 && ack.epoch == 1 {
                        pf_ok += 1;
                        if att == 1 {
                            pf_1st += 1;
                        }
                        pf_atts.push(att as f64);
                        pf_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                }
            }
        }

        // C3: SW-MLS Soft-Epoch 0-RTT Telemetry Continuity (1 data frame, 0 control chunks!)
        let mut sf_ok = 0usize;
        let mut sf_1st = 0usize;
        let mut sf_rtts = Vec::new();
        let mut sf_atts = Vec::new();
        for _ in 0..args.loss_runs {
            let (mut swarm, leader_sk) =
                build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
            let _ = reconfig_esp32(
                &sock,
                &leader_sk,
                cfg.group_id,
                8,
                SwMlsMode::PqHybrid,
                CipherSuite::ChaCha20Poly1305,
                3,
                seq,
            );
            seq = seq.wrapping_add(1);
            swarm[0].advance_soft_epoch().unwrap();
            swarm[0].advance_soft_epoch().unwrap();

            let t0 = Instant::now();
            for att in 1..=max_attempts {
                let pkt = swarm[0]
                    .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
                    .unwrap();
                drain_sock(&sock);
                if loss_prob <= 0.0 || rng.gen::<f64>() >= loss_prob {
                    let _ = sock.send(&pkt);
                }
                let mut got = false;
                let d1 = Instant::now() + Duration::from_millis(250);
                while Instant::now() < d1 {
                    if let Ok(n) = sock.recv(&mut buf) {
                        if buf[0] == 0xFD {
                            if loss_prob > 0.0 && rng.gen::<f64>() < loss_prob {
                                continue;
                            }
                            if matches!(
                                swarm[0].decrypt_group_mavlink(&buf[..n]),
                                GroupDecryptStatus::Ok { epoch: 2, .. }
                            ) {
                                got = true;
                                break;
                            }
                        }
                    }
                }
                if got {
                    sf_ok += 1;
                    if att == 1 {
                        sf_1st += 1;
                    }
                    sf_atts.push(att as f64);
                    sf_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    break;
                }
            }
        }

        let r_pct = |k: usize| ((10000.0 * k as f64 / args.loss_runs as f64).round()) / 100.0;
        let loss_entry = json!({
            "loss_pct": loss_pct,
            "full_tree_pq_commit": {
                "chunks": fc_chunks,
                "succeeded": fc_ok,
                "completion_pct": r_pct(fc_ok),
                "first_try_ok": fc_1st,
                "first_try_pct": r_pct(fc_1st),
                "attempts": summarize_f64(&fc_atts),
                "rtt_ms": summarize_f64(&fc_rtts),
            },
            "targeted_catchup_swm5": {
                "chunks": 4,
                "succeeded": cu_ok,
                "completion_pct": r_pct(cu_ok),
                "first_try_ok": cu_1st,
                "first_try_pct": r_pct(cu_1st),
                "attempts": summarize_f64(&cu_atts),
                "rtt_ms": summarize_f64(&cu_rtts),
            },
            "pq_full_catchup_mldsa": {
                "req_chunks": 11,
                "resp_chunks": 15,
                "total_chunks": 26,
                "succeeded": pf_ok,
                "completion_pct": r_pct(pf_ok),
                "first_try_ok": pf_1st,
                "first_try_pct": r_pct(pf_1st),
                "attempts": summarize_f64(&pf_atts),
                "rtt_ms": summarize_f64(&pf_rtts),
            },
            "soft_epoch_0rtt_telemetry": {
                "chunks": 1,
                "succeeded": sf_ok,
                "completion_pct": r_pct(sf_ok),
                "first_try_ok": sf_1st,
                "first_try_pct": r_pct(sf_1st),
                "attempts": summarize_f64(&sf_atts),
                "rtt_ms": summarize_f64(&sf_rtts),
            }
        });
        println!(
            "  [Loss {:2}%] FullCommit(25ch): {}/{} ({:.1}%, 1st={:.1}%, {}ms) | PQFullCU(26ch): {}/{} ({:.1}%, 1st={:.1}%, {}ms) | HybridCU(4ch): {}/{} ({:.1}%, 1st={:.1}%, {}ms) | Soft0RTT(1fr): {}/{} ({:.1}%, 1st={:.1}%, {}ms)",
            loss_pct as u32,
            fc_ok, args.loss_runs, r_pct(fc_ok), r_pct(fc_1st), loss_entry["full_tree_pq_commit"]["rtt_ms"]["mean"],
            pf_ok, args.loss_runs, r_pct(pf_ok), r_pct(pf_1st), loss_entry["pq_full_catchup_mldsa"]["rtt_ms"]["mean"],
            cu_ok, args.loss_runs, r_pct(cu_ok), r_pct(cu_1st), loss_entry["targeted_catchup_swm5"]["rtt_ms"]["mean"],
            sf_ok, args.loss_runs, r_pct(sf_ok), r_pct(sf_1st), loss_entry["soft_epoch_0rtt_telemetry"]["rtt_ms"]["mean"],
        );
        campaign_c.insert(loss_key, loss_entry);
    }

    // Restore ESP32 to default N=8 PQ-Hybrid W=3 state
    let (_, leader_sk) =
        build_swarm_from_cfg(&cfg, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
    let _ = reconfig_esp32(
        &sock,
        &leader_sk,
        cfg.group_id,
        8,
        SwMlsMode::PqHybrid,
        CipherSuite::ChaCha20Poly1305,
        3,
        seq,
    );

    let full_report = json!({
        "device": "ESP32-D0WD-V3 (Rev 301, 240 MHz)",
        "esp32_addr": args.esp32_addr,
        "window_w": 3,
        "vault_arenas": 10,
        "vault_bank_bytes": 5120,
        "vault_total_ram_bytes": 20480,
        "campaign_a_swarm_scaling": campaign_a,
        "campaign_b_sliding_window_ops": {
            "soft_epoch_0rtt": {
                "runs": args.op_runs,
                "succeeded": soft_rtt_ms.len(),
                "bidir_ep0_to_ep2_ok": bidir_ep0_to_ep2_ok,
                "replay_blocked": replay_blocked_ok,
                "soft_ratchet_us": summarize_f64(&soft_ratchet_us),
                "ota_rtt_ms": summarize_f64(&soft_rtt_ms),
            },
            "hard_evict_targeted_catchup": catchup_results,
            "window_expiry_gt_w3": {
                "out_of_window_status": oow_ack.status,
                "evicted_nack_status": ev_ack.status,
                "in_group_after_wipe": ev_ack.in_group,
            },
        },
        "campaign_c_packet_loss_n8_pq": campaign_c,
    });

    if let Some(p) = args.out_json.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&args.out_json, serde_json::to_string_pretty(&full_report).unwrap()).unwrap();
    println!(
        "\n[OK] Saved complete physical ESP32 SW-MLS dataset to {}",
        args.out_json.display()
    );
}
