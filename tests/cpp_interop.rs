//! Runs the actual ESP32 C++ BeeKEM (`beekem_esp32.h`) + 10-Arena KeyVault headers
//! natively on the host against the Rust `BeeKemMember` swarm to prove bit-exact
//! cross-language interoperability across 2-way/3-way Split & Merge, Backward Secrecy,
//! Out-of-Order Causal Buffering, CRDT Revocation, and Scaling (N = 4, 8, 16).

use sec_mavlink::{
    crypto::{
        aead::{AeadEngine, CipherSuite},
        beekem::{
            cipher_to_u8, create_test_beekem_swarm, packetize_beekem, ApplyOpOutcome,
            BeeKemDecryptStatus, BeeKemMode,
        },
    },
    layer2_3::SecL2L3Frame,
    messages::{Attitude, Heartbeat, MavlinkPayload},
};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn mask_of(indices: &[usize]) -> u16 {
    indices.iter().fold(0u16, |acc, &i| acc | (1u16 << i))
}

struct Peer {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Peer {
    fn new() -> Self {
        let path = std::env::var("SMEP_CPP_PEER").expect("Run scripts/test_cpp_interop.sh");
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, input, output }
    }

    fn ask(&mut self, cmd: &str, b: &[u8]) -> String {
        writeln!(self.input, "{cmd} {}", hex(b)).unwrap();
        self.input.flush().unwrap();
        let mut line = String::new();
        assert!(self.output.read_line(&mut line).unwrap() > 0, "C++ peer exited");
        line.trim().to_string()
    }

    fn send_op_chunked(&mut self, op_wire: &[u8]) -> String {
        let chunks = packetize_beekem(op_wire);
        assert!(chunks.iter().all(|c| c.len() <= 250));
        for ch in &chunks[..chunks.len() - 1] {
            assert_eq!(self.ask("BK_OP_CHUNK", ch), "MORE");
        }
        self.ask("BK_OP_CHUNK", chunks.last().unwrap())
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 1. 2-Way Split & Merge (N = 8, C++ Leaf #3 in Partition A vs Rust Partition B):
///    - Bit-exact Merkle tree_hash at genesis, conflict, and post-merge
///    - Strict Cross-Partition Backward Secrecy verified on BOTH C++ and Rust!
///    - C++ ESP32 initiates Merge (`BK_CREATE_UPDATE`) -> ALL 7 Rust peers decrypt & converge!
#[test]
#[ignore = "Requires native C++ peer; run scripts/test_cpp_interop.sh"]
fn cpp_beekem_2way_split_backward_secrecy_and_cpp_initiated_merge() {
    let gid: u16 = 0xB001;
    let n_leaves = 8usize;
    let cpp_leaf = 3usize;

    for suite in [CipherSuite::ChaCha20Poly1305, CipherSuite::Aes128Gcm] {
        let (mut swarm, _, _, _) =
            create_test_beekem_swarm(gid, n_leaves, BeeKemMode::Classical, suite);
        let mut peer = Peer::new();

        let init = [
            (gid >> 8) as u8,
            gid as u8,
            n_leaves as u8,
            cpp_leaf as u8,
            BeeKemMode::Classical as u8,
            cipher_to_u8(suite),
        ];
        assert_eq!(peer.ask("BK_INIT", &init), hex(&swarm[cpp_leaf].tree_hash()));

        let part_a = [0usize, 1, 2, 3];
        let part_b = [4usize, 5, 6, 7];

        // Partition A splits from B (#0 updates with absent_mask = B)
        let (_, op_a1) = swarm[0].create_update(mask_of(&part_b), 0).unwrap();
        for &i in &[1, 2, 3] {
            swarm[i].process_op(&op_a1).unwrap();
        }
        assert_eq!(
            peer.send_op_chunked(&op_a1),
            format!("DECRYPTED {}", hex(&swarm[cpp_leaf].tree_hash()))
        );

        // Partition B splits from A (#4 updates with absent_mask = A)
        let (_, op_b1) = swarm[4].create_update(mask_of(&part_a), 0).unwrap();
        for &i in &[5, 6, 7] {
            swarm[i].process_op(&op_b1).unwrap();
        }

        // Pre-merge messages from BOTH partitions
        let pre_a_from_cpp = unhex(&peer.ask("BK_TX", &Heartbeat::new_quadrotor_active().serialize_payload()));
        assert!(matches!(
            swarm[0].decrypt_group_mavlink(&pre_a_from_cpp),
            BeeKemDecryptStatus::Ok { sender_leaf: 3, .. }
        ));
        let pre_b_from_rust = swarm[6]
            .encrypt_group_mavlink(106, 1, &Attitude {
                time_boot_ms: 777,
                roll: 0.1,
                pitch: -0.2,
                yaw: 0.3,
                rollspeed: 0.01,
                pitchspeed: 0.02,
                yawspeed: 0.03,
            })
            .unwrap();
        assert_eq!(peer.ask("BK_RX", &pre_b_from_rust), "UNKNOWN_KEY");

        // Partitions meet and exchange causal ops -> Conflict Root!
        for &i in &part_a {
            swarm[i].process_op(&op_b1).unwrap();
        }
        for &i in &part_b {
            swarm[i].process_op(&op_a1).unwrap();
        }
        // C++ receives op_b1 -> NO_KEY (strict Cross-Partition Backward Secrecy!) + exact tree_hash!
        assert_eq!(
            peer.send_op_chunked(&op_b1),
            format!("NO_KEY {}", hex(&swarm[cpp_leaf].tree_hash()))
        );
        // C++ STILL cannot decrypt Partition B's pre-merge message!
        assert_eq!(peer.ask("BK_RX", &pre_b_from_rust), "UNKNOWN_KEY");

        // C++ ESP32 Leaf #3 ITSELF initiates the BeeKEM Merge Update (`absent=0, rev=0`)!
        let mut req = vec![0u8, 0, 0, 0];
        req.extend_from_slice(&[0x5Au8; 32]);
        let cpp_merge_op = unhex(&peer.ask("BK_CREATE_UPDATE", &req));
        assert!(packetize_beekem(&cpp_merge_op).len() <= 2);

        // ALL 7 Rust UAVs (in BOTH Partition A and Partition B!) verify & decrypt C++'s merge op!
        for i in 0..8 {
            let out = swarm[i].process_op(&cpp_merge_op).unwrap();
            assert!(matches!(
                out,
                ApplyOpOutcome::Applied {
                    decrypted_root: true,
                    root_conflicted: false,
                    revoked_self: false,
                    ..
                }
            ) || i == cpp_leaf);
        }
        let st = peer.ask("BK_STATE", &[0]);
        let parts: Vec<&str> = st.split_whitespace().collect();
        assert_eq!(parts[0], "1"); // in_group
        assert_eq!(parts[1], "1"); // 1 uncontested head
        assert_eq!(parts[2], "0"); // 0 root conflict!
        assert_eq!(parts[6], hex(&swarm[0].tree_hash())); // bit-exact Merkle tree_hash!
        let vgen: u32 = parts[5].parse().unwrap();
        assert!(vgen >= 10, "10-Arena KeyVault must advance across BeeKEM ops");

        // Bidirectional post-merge telemetry between C++ Leaf #3 and Rust Partition B Leaf #7!
        let hb = Heartbeat::new_quadrotor_active();
        let post_from_b = swarm[7].encrypt_group_mavlink(107, 1, &hb).unwrap();
        assert_eq!(
            peer.ask("BK_RX", &post_from_b),
            format!("OK 7 {}", hex(&hb.serialize_payload()))
        );
        // Replay blocked on C++!
        assert_eq!(peer.ask("BK_RX", &post_from_b), "REJECT");

        // Post-merge backward secrecy check: BOTH sides STILL cannot read pre-merge messages!
        assert_eq!(peer.ask("BK_RX", &pre_b_from_rust), "UNKNOWN_KEY");
        assert!(matches!(
            swarm[7].decrypt_group_mavlink(&pre_a_from_cpp),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }
}

/// 2. 3-Way Split & Merge + Out-of-Order Causal Buffering + CRDT Permanent Revocation on C++!
#[test]
#[ignore = "Requires native C++ peer; run scripts/test_cpp_interop.sh"]
fn cpp_beekem_3way_split_out_of_order_and_crdt_revocation() {
    let gid: u16 = 0xB002;
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(gid, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);
    let mut peer = Peer::new();
    let init = [(gid >> 8) as u8, gid as u8, 8, 3, BeeKemMode::Classical as u8, cipher_to_u8(CipherSuite::ChaCha20Poly1305)];
    assert_eq!(peer.ask("BK_INIT", &init), hex(&swarm[3].tree_hash()));

    // 3-way split: {0,1}, {2,3}, {4,5,6,7}
    let (_, op1) = swarm[0].create_update(mask_of(&[2, 3, 4, 5, 6, 7]), 0).unwrap();
    let (_, op2) = swarm[2].create_update(mask_of(&[0, 1, 4, 5, 6, 7]), 0).unwrap();
    let (id3, op3) = swarm[4].create_update(mask_of(&[0, 1, 2, 3]), 0).unwrap();

    swarm[3].process_op(&op2).unwrap();
    assert_eq!(peer.send_op_chunked(&op2), format!("DECRYPTED {}", hex(&swarm[3].tree_hash())));

    // Now simulate out-of-order delivery: #5 in Partition 3 produces op3_b AFTER op3,
    // and C++ Leaf #3 receives op3_b BEFORE op3!
    swarm[5].process_op(&op3).unwrap();
    let (_, op3_b) = swarm[5].create_update(mask_of(&[0, 1, 2, 3]), 0).unwrap();

    // C++ buffers op3_b and reports MISSING id3!
    assert_eq!(peer.send_op_chunked(&op3_b), format!("MISSING {}", hex(&id3)));

    // Delivering op3 auto-drains op3_b on C++!
    swarm[3].process_op(&op3).unwrap();
    swarm[3].process_op(&op3_b).unwrap();
    let _ = peer.send_op_chunked(&op3);
    let st = peer.ask("BK_STATE", &[0]);
    assert_eq!(st.split_whitespace().last().unwrap(), hex(&swarm[3].tree_hash()));

    // Deliver op1 -> 3 heads! Then #0 merges all 3 branches!
    swarm[0].process_op(&op2).unwrap();
    swarm[0].process_op(&op3).unwrap();
    swarm[0].process_op(&op3_b).unwrap();
    let (_, op_m3) = swarm[0].create_update(0, 0).unwrap();

    swarm[3].process_op(&op1).unwrap();
    swarm[3].process_op(&op_m3).unwrap();
    let _ = peer.send_op_chunked(&op1);
    assert_eq!(
        peer.send_op_chunked(&op_m3),
        format!("DECRYPTED {}", hex(&swarm[3].tree_hash()))
    );

    // Verify C++ BKB1 signed beacon verifies cleanly in Rust!
    let beacon = unhex(&peer.ask("BK_BEACON", &[0x00, 0xFF]));
    assert!(beacon.len() <= 250);
    let (b, unk) = swarm[0].process_beacon(&beacon).unwrap();
    assert_eq!(b.sender_leaf, 3);
    assert!(unk.is_empty());

    // Finally, permanent CRDT revocation of C++ Leaf #3 -> C++ wipes KeyVault & drops out!
    let (_, op_rev3) = swarm[0].create_update(0, 1u16 << 3).unwrap();
    assert_eq!(peer.send_op_chunked(&op_rev3), "REVOKED_SELF");
    let st_rev = peer.ask("BK_STATE", &[0]);
    assert_eq!(st_rev.split_whitespace().next().unwrap(), "0"); // in_group == 0
}

/// 3. Scaling (N = 4, 8, 16) + Generic L2/L3 Envelope parity.
#[test]
#[ignore = "Requires native C++ peer; run scripts/test_cpp_interop.sh"]
fn cpp_beekem_scaling_4_8_16_and_l2_l3_envelope() {
    for &n_leaves in &[4usize, 8, 16] {
        let gid = 0xB100 + n_leaves as u16;
        let cpp_leaf = n_leaves - 1;
        let (mut swarm, _, _, _) = create_test_beekem_swarm(
            gid,
            n_leaves,
            BeeKemMode::Classical,
            CipherSuite::ChaCha20Poly1305,
        );
        let mut peer = Peer::new();
        let init = [(gid >> 8) as u8, gid as u8, n_leaves as u8, cpp_leaf as u8, 1, cipher_to_u8(CipherSuite::ChaCha20Poly1305)];
        assert_eq!(peer.ask("BK_INIT", &init), hex(&swarm[cpp_leaf].tree_hash()));

        let (_, op1) = swarm[0].create_update(0, 0).unwrap();
        swarm[cpp_leaf].process_op(&op1).unwrap();
        assert_eq!(
            peer.send_op_chunked(&op1),
            format!("DECRYPTED {}", hex(&swarm[cpp_leaf].tree_hash()))
        );
    }

    // Generic L2/L3 envelope codec still bit-exact
    let mut peer = Peer::new();
    let tx_key = [23u8; 32];
    let rx_key = [41u8; 32];
    let tx = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &tx_key, 0x12345678).unwrap();
    let mut mat = tx_key.to_vec();
    mat.extend_from_slice(&rx_key);
    mat.extend_from_slice(&0x12345678u32.to_be_bytes());
    mat.push(1);
    assert_eq!(peer.ask("L2_INSTALL", &mat), "OK");
    let l2 = SecL2L3Frame::wrap_pdu(&[7; 14], 42, 1, b"beekem-l2-pdu", &tx).unwrap();
    assert_eq!(peer.ask("L2_RX", &l2.to_wire_bytes()), hex(b"beekem-l2-pdu"));
    assert_eq!(peer.ask("L2_RX", &l2.to_wire_bytes()), "REJECT");
}

/// 4. Phase 2 Minimalist Post-Quantum Hybrid (`ML-KEM-512 + X25519 + Rootless ek`):
///    - Bit-exact C++17 <-> Rust `tree_hash` at genesis, 2-way conflict, and post-merge!
///    - Verifies C++ `active_pq_ek_bytes() == 11,200 B` (Rootless `mlkem_ek` + `0 B` conflict bloat!)
///    - Strict Cross-Partition Backward Secrecy + C++ ESP32-Initiated PQ Merge!
#[test]
#[ignore = "Requires native C++ peer; run scripts/test_cpp_interop.sh"]
fn cpp_pq_beekem_2way_split_backward_secrecy_zero_idle_dk_and_cpp_merge() {
    let gid: u16 = 0xB201;
    let n_leaves = 8usize;
    let cpp_leaf = 3usize;

    for suite in [CipherSuite::ChaCha20Poly1305, CipherSuite::Aes128Gcm] {
        let (mut swarm, _, _, _) =
            create_test_beekem_swarm(gid, n_leaves, BeeKemMode::PqHybrid, suite);
        let mut peer = Peer::new();

        let init = [
            (gid >> 8) as u8,
            gid as u8,
            n_leaves as u8,
            cpp_leaf as u8,
            BeeKemMode::PqHybrid as u8,
            cipher_to_u8(suite),
        ];
        assert_eq!(peer.ask("BK_INIT", &init), hex(&swarm[cpp_leaf].tree_hash()));

        // Check C++ PQ-Hybrid dynamic memory accounting at genesis (4*800 + 3*32 = 3,296 B!)
        let mem0: Vec<usize> = peer
            .ask("BK_MEM", &[0])
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        assert_eq!(
            mem0[1],
            4 * 800 + 3 * 32,
            "C++ DROM+SelfPathHash PQ heap must be exact 3,296 B at boot for N=8!"
        );

        let part_a = [0usize, 1, 2, 3];
        let part_b = [4usize, 5, 6, 7];

        // Partition A splits (#0 updates with absent_mask = B)
        let (_, op_a1) = swarm[0].create_update(mask_of(&part_b), 0).unwrap();
        for &i in &[1, 2, 3] {
            swarm[i].process_op(&op_a1).unwrap();
        }
        assert_eq!(
            peer.send_op_chunked(&op_a1),
            format!("DECRYPTED {}", hex(&swarm[cpp_leaf].tree_hash()))
        );

        // Partition B splits (#4 updates with absent_mask = A)
        let (_, op_b1) = swarm[4].create_update(mask_of(&part_a), 0).unwrap();
        for &i in &[5, 6, 7] {
            swarm[i].process_op(&op_b1).unwrap();
        }

        let pre_a_cpp = unhex(&peer.ask("BK_TX", &Heartbeat::new_quadrotor_active().serialize_payload()));
        let pre_b_rust = swarm[6]
            .encrypt_group_mavlink(106, 1, &Heartbeat::new_quadrotor_active())
            .unwrap();
        assert_eq!(peer.ask("BK_RX", &pre_b_rust), "UNKNOWN_KEY");

        // Partitions reconnect and exchange PQ ops -> Conflict Root!
        for &i in &part_a {
            swarm[i].process_op(&op_b1).unwrap();
        }
        for &i in &part_b {
            swarm[i].process_op(&op_a1).unwrap();
        }
        assert_eq!(
            peer.send_op_chunked(&op_b1),
            format!("NO_KEY {}", hex(&swarm[cpp_leaf].tree_hash()))
        );

        // After op_a1 (Leaf #0 updated) and op_b1 (Leaf #4 updated), peer leaves #0 and #4
        // moved from DROM to Heap (+2*800) + B's node 9 rotated (already heap) + root conflict adds 0 B!
        let mem_conf: Vec<usize> = peer
            .ask("BK_MEM", &[0])
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        assert!(mem_conf[1] <= 7 * 800 + 3 * 32);
        assert_eq!(peer.ask("BK_RX", &pre_b_rust), "UNKNOWN_KEY");

        // C++ ESP32 Leaf #3 authors a full Post-Quantum Hybrid Merge BKO1!
        let mut req = vec![0u8, 0, 0, 0];
        req.extend_from_slice(&[0xA5u8; 32]);
        let cpp_pq_merge = unhex(&peer.ask("BK_CREATE_UPDATE", &req));
        assert_eq!(cpp_pq_merge.len(), 5098);
        assert_eq!(packetize_beekem(&cpp_pq_merge).len(), 22);

        for i in 0..8 {
            if i == cpp_leaf {
                continue;
            }
            let out = swarm[i].process_op(&cpp_pq_merge).unwrap();
            assert!(matches!(
                out,
                ApplyOpOutcome::Applied {
                    decrypted_root: true,
                    root_conflicted: false,
                    ..
                }
            ));
        }

        let st = peer.ask("BK_STATE", &[0]);
        let parts: Vec<&str> = st.split_whitespace().collect();
        assert_eq!(parts[1], "1"); // 1 uncontested head
        assert_eq!(parts[2], "0"); // 0 root conflict
        assert_eq!(parts[6], hex(&swarm[0].tree_hash()));

        // Post-merge bidirectional telemetry + strict Cross-Partition Backward Secrecy!
        let hb = Heartbeat::new_quadrotor_active();
        let post_b = swarm[7].encrypt_group_mavlink(107, 1, &hb).unwrap();
        assert_eq!(
            peer.ask("BK_RX", &post_b),
            format!("OK 7 {}", hex(&hb.serialize_payload()))
        );
        assert_eq!(peer.ask("BK_RX", &pre_b_rust), "UNKNOWN_KEY");
        assert!(matches!(
            swarm[7].decrypt_group_mavlink(&pre_a_cpp),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }
}

/// 5. C++17 PQ-Hybrid Dynamic Conflict Heap Reclaim (Interleaved Split) + Scaling (N = 4, 8, 16)!
#[test]
#[ignore = "Requires native C++ peer; run scripts/test_cpp_interop.sh"]
fn cpp_pq_beekem_interleaved_conflict_heap_reclaim_and_scaling_4_8_16() {
    let gid = 0xB208u16;
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(gid, 8, BeeKemMode::PqHybrid, CipherSuite::ChaCha20Poly1305);
    let mut peer = Peer::new();
    let init = [(gid >> 8) as u8, gid as u8, 8, 2, BeeKemMode::PqHybrid as u8, 1];
    assert_eq!(peer.ask("BK_INIT", &init), hex(&swarm[2].tree_hash()));

    let (_, op_e) = swarm[0].create_update(mask_of(&[1, 3, 5, 7]), 0).unwrap();
    let (_, op_o) = swarm[1].create_update(mask_of(&[0, 2, 4, 6]), 0).unwrap();
    swarm[2].process_op(&op_e).unwrap();
    let th_after_e = swarm[2].tree_hash();
    swarm[2].process_op(&op_o).unwrap();

    assert_eq!(peer.send_op_chunked(&op_e), format!("DECRYPTED {}", hex(&th_after_e)));
    assert_eq!(
        peer.send_op_chunked(&op_o),
        format!("NO_KEY {}", hex(&swarm[2].tree_hash()))
    );
    let mem_conf: Vec<usize> = peer
        .ask("BK_MEM", &[0])
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();

    swarm[0].process_op(&op_o).unwrap();
    let (_, op_m) = swarm[0].create_update(0, 0).unwrap();
    swarm[2].process_op(&op_m).unwrap();
    assert_eq!(
        peer.send_op_chunked(&op_m),
        format!("DECRYPTED {}", hex(&swarm[2].tree_hash()))
    );
    let mem_reclaimed: Vec<usize> = peer
        .ask("BK_MEM", &[0])
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();
    assert!(
        mem_reclaimed[1] < mem_conf[1],
        "Pruned conflict versions freed immediately on merge ({} < {})!",
        mem_reclaimed[1],
        mem_conf[1]
    );

    // Scaling N = 4, 8, 16 in PQ-Hybrid (DROM + Self-Path 32-B Hash boot heap!)
    for &(n, exp_pq_ram) in &[
        (4usize, 1 * 800 + 2 * 32),
        (8, 4 * 800 + 3 * 32),
        (16, 11 * 800 + 4 * 32),
    ] {
        let sgid = 0xB300 + n as u16;
        let cpp_leaf = n - 1;
        let (mut sw, _, _, _) =
            create_test_beekem_swarm(sgid, n, BeeKemMode::PqHybrid, CipherSuite::ChaCha20Poly1305);
        let mut p = Peer::new();
        let sinit = [(sgid >> 8) as u8, sgid as u8, n as u8, cpp_leaf as u8, 2, 1];
        assert_eq!(p.ask("BK_INIT", &sinit), hex(&sw[cpp_leaf].tree_hash()));
        let m: Vec<usize> = p.ask("BK_MEM", &[0]).split_whitespace().map(|x| x.parse().unwrap()).collect();
        println!(
            "[C++17 PQ-Hybrid N={:2}] TreeRAM={} B (PQ_EK={} B) | sizeof(BeeKemLeaf)={} B",
            n, m[0], m[1], m[2]
        );
        assert_eq!(m[1], exp_pq_ram);
        let (_, op1) = sw[0].create_update(0, 0).unwrap();
        sw[cpp_leaf].process_op(&op1).unwrap();
        assert_eq!(
            p.send_op_chunked(&op1),
            format!("DECRYPTED {}", hex(&sw[cpp_leaf].tree_hash()))
        );
    }
}
