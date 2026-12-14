//! Comprehensive cryptographic & distributed-partition test suite for Embedded BeeKEM
//! (Phase 1: Classical X25519 + Ed25519 + ChaCha20-Poly1305/AES-128-GCM).

use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::beekem::{
    create_test_beekem_swarm, packetize_beekem, ApplyOpOutcome, BeeKemDecryptStatus, BeeKemMember,
    BeeKemMode, BeeKemReassembler,
};
use sec_mavlink::messages::standard::{Attitude, Heartbeat};

fn broadcast_op_to(swarm: &mut [BeeKemMember], indices: &[usize], op_wire: &[u8]) {
    let chunks = packetize_beekem(op_wire);
    for ch in &chunks {
        assert!(ch.len() <= 250, "SMC1 chunk exceeded 250-B ESP-NOW MTU: {}", ch.len());
    }
    for &idx in indices {
        let mut reasm = BeeKemReassembler::new();
        let mut full = None;
        for ch in &chunks {
            if let Some(f) = reasm.feed(ch) {
                full = Some(f);
            }
        }
        let f = full.expect("Reassembly must succeed");
        swarm[idx].process_op(&f).expect("process_op failed");
    }
}

fn mask_of(indices: &[usize]) -> u16 {
    let mut m = 0u16;
    for &i in indices {
        m |= 1u16 << i;
    }
    m
}

/// 1. Classic 2-Way Split (8 -> {0..3} + {4..7}) and 1-Op Merge back to 8:
///    - Proves strict Cross-Partition Backward Secrecy: A CANNOT decrypt B's pre-merge messages,
///      and B CANNOT decrypt A's pre-merge messages (even AFTER merging!).
///    - Proves deterministic BeeKEM tree_hash convergence regardless of arrival order!
///    - Proves O(log N) merge size (fits in 2 x <=250 B ESP-NOW chunks!).
#[test]
fn test_beekem_2way_split_cross_partition_backward_secrecy_and_merge() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBEE1, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);

    let part_a = [0usize, 1, 2, 3];
    let part_b = [4usize, 5, 6, 7];
    let all = [0usize, 1, 2, 3, 4, 5, 6, 7];

    // Partition A isolates B (absent_mask = B)
    let (_, op_a1) = swarm[0].create_update(mask_of(&part_b), 0).unwrap();
    broadcast_op_to(&mut swarm, &[1, 2, 3], &op_a1);

    // Partition B isolates A (absent_mask = A)
    let (_, op_b1) = swarm[4].create_update(mask_of(&part_a), 0).unwrap();
    broadcast_op_to(&mut swarm, &[5, 6, 7], &op_b1);

    // Both partitions send private telemetry while split!
    let msg_a_pre = swarm[1]
        .encrypt_group_mavlink(101, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    let msg_b_pre = swarm[6]
        .encrypt_group_mavlink(106, 1, &Attitude {
            time_boot_ms: 4242,
            roll: 0.25,
            pitch: -0.15,
            yaw: 1.5,
            rollspeed: 0.01,
            pitchspeed: 0.02,
            yawspeed: 0.03,
        })
        .unwrap();

    // Intra-partition communication works cleanly
    assert!(matches!(
        swarm[3].decrypt_group_mavlink(&msg_a_pre),
        BeeKemDecryptStatus::Ok { sender_leaf: 1, .. }
    ));
    assert!(matches!(
        swarm[4].decrypt_group_mavlink(&msg_b_pre),
        BeeKemDecryptStatus::Ok { sender_leaf: 6, .. }
    ));
    // Cross-partition messages are completely unreadable!
    assert!(matches!(
        swarm[5].decrypt_group_mavlink(&msg_a_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));
    assert!(matches!(
        swarm[2].decrypt_group_mavlink(&msg_b_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));

    // Partitions physically meet and exchange causal ops (A gets op_b1, B gets op_a1)
    for &i in &part_a {
        let res = swarm[i].process_op(&op_b1).unwrap();
        assert!(matches!(
            res,
            ApplyOpOutcome::Applied {
                decrypted_root: false,
                root_conflicted: true,
                revoked_self: false,
                ..
            }
        ));
    }
    for &i in &part_b {
        let res = swarm[i].process_op(&op_a1).unwrap();
        assert!(matches!(
            res,
            ApplyOpOutcome::Applied {
                decrypted_root: false,
                root_conflicted: true,
                revoked_self: false,
                ..
            }
        ));
    }

    // CRITICAL CHECK 1: Deterministic Conflict Tree Convergence regardless of order!
    let th_conflicted = swarm[0].tree_hash();
    for m in &swarm {
        assert_eq!(m.tree_hash(), th_conflicted);
        assert!(m.root_is_conflicted());
        assert_eq!(m.heads.len(), 2);
    }

    // CRITICAL CHECK 2: STRICT BACKWARD SECRECY — Even after receiving each other's ops,
    // A STILL CANNOT read B's pre-merge message, and B STILL CANNOT read A's pre-merge message!
    for &i in &part_a {
        assert!(matches!(
            swarm[i].decrypt_group_mavlink(&msg_b_pre),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }
    for &i in &part_b {
        assert!(matches!(
            swarm[i].decrypt_group_mavlink(&msg_a_pre),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }

    // Leaf #0 triggers ONE BeeKEM Merge Update (`absent_mask = 0`, auto-binds BOTH heads!)
    let (_, op_merge) = swarm[0].create_update(0, 0).unwrap();
    let merge_chunks = packetize_beekem(&op_merge);
    println!(
        "[2-Way Merge N=8] op_merge={} B ({} x <=250B ESP-NOW chunks)",
        op_merge.len(),
        merge_chunks.len()
    );
    assert!(merge_chunks.len() <= 2, "O(log N) 2-way classical merge should fit in <=2 ESP-NOW chunks!");

    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_merge);

    // Every single UAV converges to 0 conflicts, 1 head, identical tree_hash!
    let th_merged = swarm[0].tree_hash();
    for m in &swarm {
        assert_eq!(m.tree_hash(), th_merged);
        assert!(!m.root_is_conflicted());
        assert_eq!(m.total_conflict_versions(), 0);
        assert_eq!(m.heads.len(), 1);
    }

    // Post-merge bidirectional telemetry works across ALL 8 UAVs!
    let post_from_b = swarm[7]
        .encrypt_group_mavlink(107, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    for &i in &all {
        if i != 7 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&post_from_b),
                BeeKemDecryptStatus::Ok { sender_leaf: 7, .. }
            ));
        }
    }

    // CRITICAL CHECK 3: Even AFTER merge completed, pre-merge messages remain SECRET across partitions!
    for &i in &part_a {
        assert!(matches!(
            swarm[i].decrypt_group_mavlink(&msg_b_pre),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }
    for &i in &part_b {
        assert!(matches!(
            swarm[i].decrypt_group_mavlink(&msg_a_pre),
            BeeKemDecryptStatus::UnknownKey { .. }
        ));
    }
}

/// 2. 3-Way Simultaneous Split ({0,1} + {2,3} + {4,5,6,7}) -> 3-Head Conflict -> 1-Op Merge!
#[test]
fn test_beekem_3way_split_and_single_op_merge() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBEE3, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);

    let g1 = [0usize, 1];
    let g2 = [2usize, 3];
    let g3 = [4usize, 5, 6, 7];

    let (_, op1) = swarm[0].create_update(mask_of(&[2, 3, 4, 5, 6, 7]), 0).unwrap();
    broadcast_op_to(&mut swarm, &[1], &op1);

    let (_, op2) = swarm[2].create_update(mask_of(&[0, 1, 4, 5, 6, 7]), 0).unwrap();
    broadcast_op_to(&mut swarm, &[3], &op2);

    let (_, op3) = swarm[5].create_update(mask_of(&[0, 1, 2, 3]), 0).unwrap();
    broadcast_op_to(&mut swarm, &[4, 6, 7], &op3);

    let m1 = swarm[1].encrypt_group_mavlink(101, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let m2 = swarm[3].encrypt_group_mavlink(103, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let m3 = swarm[7].encrypt_group_mavlink(107, 1, &Heartbeat::new_quadrotor_active()).unwrap();

    // Deliver all 3 concurrent ops in DIFFERENT permutations to different nodes!
    broadcast_op_to(&mut swarm, &g1, &op2);
    broadcast_op_to(&mut swarm, &g1, &op3);

    broadcast_op_to(&mut swarm, &g2, &op3);
    broadcast_op_to(&mut swarm, &g2, &op1);

    broadcast_op_to(&mut swarm, &g3, &op1);
    broadcast_op_to(&mut swarm, &g3, &op2);

    // All 8 nodes must have 3 heads, identical Merkle tree_hash, and ZERO cross-partition decryption!
    let th3 = swarm[0].tree_hash();
    for m in &swarm {
        assert_eq!(m.heads.len(), 3);
        assert!(m.root_is_conflicted());
        assert_eq!(m.tree_hash(), th3);
    }
    assert!(matches!(swarm[0].decrypt_group_mavlink(&m2), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[0].decrypt_group_mavlink(&m3), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[2].decrypt_group_mavlink(&m1), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[2].decrypt_group_mavlink(&m3), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[4].decrypt_group_mavlink(&m1), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[4].decrypt_group_mavlink(&m2), BeeKemDecryptStatus::UnknownKey { .. }));

    // Single merge update from Leaf #2 collapses ALL 3 branches in 1 op!
    let (_, op_m) = swarm[2].create_update(0, 0).unwrap();
    let m_chunks = packetize_beekem(&op_m);
    println!(
        "[3-Way Merge N=8] op_m={} B ({} x <=250B chunks)",
        op_m.len(),
        m_chunks.len()
    );
    broadcast_op_to(&mut swarm, &[0, 1, 3, 4, 5, 6, 7], &op_m);

    let th_done = swarm[2].tree_hash();
    for m in &swarm {
        assert_eq!(m.tree_hash(), th_done);
        assert_eq!(m.heads.len(), 1);
        assert!(!m.root_is_conflicted());
    }
    let post = swarm[6].encrypt_group_mavlink(106, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    for i in 0..8 {
        if i != 6 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&post),
                BeeKemDecryptStatus::Ok { sender_leaf: 6, .. }
            ));
        }
    }
}

/// 3. Asymmetric Split ({0,1,2} vs {3,4,5,6,7}) AND Interleaved Split ({0,2,4,6} vs {1,3,5,7}):
///    Verifies the `covered_mask` soundness/completeness invariant under non-subtree partitions!
#[test]
fn test_beekem_asymmetric_and_interleaved_splits_covered_mask() {
    // Case A: Asymmetric {0,1,2} vs {3,4,5,6,7} where #4 (not #3) updates B!
    {
        let (mut swarm, _, _, _) =
            create_test_beekem_swarm(0xBEE4, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);
        let a = [0usize, 1, 2];
        let b = [3usize, 4, 5, 6, 7];

        let (_, op_a) = swarm[0].create_update(mask_of(&b), 0).unwrap();
        broadcast_op_to(&mut swarm, &[1, 2], &op_a);

        let (_, op_b) = swarm[4].create_update(mask_of(&a), 0).unwrap();
        broadcast_op_to(&mut swarm, &[3, 5, 6, 7], &op_b);

        // Exchange & merge via #4
        broadcast_op_to(&mut swarm, &a, &op_b);
        broadcast_op_to(&mut swarm, &b, &op_a);

        let (_, op_m) = swarm[4].create_update(0, 0).unwrap();
        broadcast_op_to(&mut swarm, &[0, 1, 2, 3, 5, 6, 7], &op_m);

        // Every single UAV including #3 (boundary node!) MUST decrypt post-merge telemetry!
        let pkt = swarm[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
        for i in 1..8 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&pkt),
                BeeKemDecryptStatus::Ok { sender_leaf: 0, .. }
            ));
        }
    }

    // Case B: Worst-case Interleaved Odd/Even Split {0,2,4,6} vs {1,3,5,7}
    {
        let (mut swarm, _, _, _) =
            create_test_beekem_swarm(0xBEE5, 8, BeeKemMode::Classical, CipherSuite::Aes128Gcm);
        let evens = [0usize, 2, 4, 6];
        let odds = [1usize, 3, 5, 7];

        let (_, op_e) = swarm[0].create_update(mask_of(&odds), 0).unwrap();
        broadcast_op_to(&mut swarm, &[2, 4, 6], &op_e);

        let (_, op_o) = swarm[1].create_update(mask_of(&evens), 0).unwrap();
        broadcast_op_to(&mut swarm, &[3, 5, 7], &op_o);

        let pre_e = swarm[2].encrypt_group_mavlink(102, 1, &Heartbeat::new_quadrotor_active()).unwrap();
        let pre_o = swarm[5].encrypt_group_mavlink(105, 1, &Heartbeat::new_quadrotor_active()).unwrap();

        broadcast_op_to(&mut swarm, &evens, &op_o);
        broadcast_op_to(&mut swarm, &odds, &op_e);

        // Zero cross-partition leakage even under maximally interleaved conflicts
        assert!(matches!(swarm[1].decrypt_group_mavlink(&pre_e), BeeKemDecryptStatus::UnknownKey { .. }));
        assert!(matches!(swarm[0].decrypt_group_mavlink(&pre_o), BeeKemDecryptStatus::UnknownKey { .. }));

        let (_, op_m) = swarm[0].create_update(0, 0).unwrap();
        println!(
            "[Interleaved Split Merge N=8] op_m={} B ({} ch)",
            op_m.len(),
            packetize_beekem(&op_m).len()
        );
        broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_m);

        let post = swarm[5].encrypt_group_mavlink(105, 1, &Heartbeat::new_quadrotor_active()).unwrap();
        for i in 0..8 {
            if i != 5 {
                assert!(matches!(
                    swarm[i].decrypt_group_mavlink(&post),
                    BeeKemDecryptStatus::Ok { sender_leaf: 5, .. }
                ));
            }
        }
    }
}

/// 4. Simultaneous Double-Merge Race (`#0` and `#4` both fire Merge at the exact same millisecond!):
///    Proves ZERO telemetry drop during concurrent merge collision + clean resolution on next op!
#[test]
fn test_beekem_simultaneous_double_merge_race_zero_drop() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBEE6, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);
    let a = [0usize, 1, 2, 3];
    let b = [4usize, 5, 6, 7];

    let (_, op_a) = swarm[0].create_update(mask_of(&b), 0).unwrap();
    broadcast_op_to(&mut swarm, &[1, 2, 3], &op_a);
    let (_, op_b) = swarm[4].create_update(mask_of(&a), 0).unwrap();
    broadcast_op_to(&mut swarm, &[5, 6, 7], &op_b);

    broadcast_op_to(&mut swarm, &a, &op_b);
    broadcast_op_to(&mut swarm, &b, &op_a);

    // RACE: #0 and #4 BOTH simultaneously issue merge updates before seeing each other's merge!
    let (_, op_m1) = swarm[0].create_update(0, 0).unwrap();
    let (_, op_m2) = swarm[4].create_update(0, 0).unwrap();

    // Deliver op_m1 to everyone else and op_m2 to everyone else
    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_m1);
    broadcast_op_to(&mut swarm, &[0, 1, 2, 3, 5, 6, 7], &op_m2);

    // Root is temporarily conflicted (2 heads: op_m1, op_m2), YET EVERY SINGLE UAV CAN DECRYPT BOTH!
    let pkt_m1 = swarm[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let pkt_m2 = swarm[4].encrypt_group_mavlink(104, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    for i in 0..8 {
        assert_eq!(swarm[i].heads.len(), 2);
        if i != 0 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&pkt_m1),
                BeeKemDecryptStatus::Ok { sender_leaf: 0, .. }
            ));
        }
        if i != 4 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&pkt_m2),
                BeeKemDecryptStatus::Ok { sender_leaf: 4, .. }
            ));
        }
    }

    // One follow-up update resolves the double-merge conflict cleanly to 1 uncontested head!
    let (_, op_clean) = swarm[0].create_update(0, 0).unwrap();
    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_clean);
    for m in &swarm {
        assert_eq!(m.heads.len(), 1);
        assert!(!m.root_is_conflicted());
    }
}

/// 5. Concurrent CRDT Permanent Revocation during Partition + Merge:
///    Partition A permanently revokes compromised Leaf #5; upon merge with B, #5 is wiped & locked out!
#[test]
fn test_beekem_crdt_permanent_revocation_survives_merge() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBEE7, 8, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);
    let a = [0usize, 1, 2, 3];
    let b = [4usize, 5, 6, 7];

    // Partition A learns #5 is captured and permanently revokes #5 while partitioned from B!
    let (_, op_a_rev) = swarm[0].create_update(mask_of(&[4, 6, 7]), 1u16 << 5).unwrap();
    broadcast_op_to(&mut swarm, &[1, 2, 3], &op_a_rev);

    // Partition B didn't know yet and ran its own partition update
    let (_, op_b) = swarm[4].create_update(mask_of(&a), 0).unwrap();
    broadcast_op_to(&mut swarm, &[5, 6, 7], &op_b);

    // Partitions reconnect and exchange ops
    broadcast_op_to(&mut swarm, &a, &op_b);
    for &i in &b {
        let out = swarm[i].process_op(&op_a_rev).unwrap();
        if i == 5 {
            assert!(matches!(out, ApplyOpOutcome::Applied { revoked_self: true, .. }));
            assert!(!swarm[5].in_group);
        }
    }

    // Healthy node #4 triggers Merge (CRDT OR-set ensures revoked_mask keeps bit 5 set!)
    let (_, op_m) = swarm[4].create_update(0, 0).unwrap();
    broadcast_op_to(&mut swarm, &[0, 1, 2, 3, 6, 7], &op_m);

    // Even if compromised #5 intercepts op_m, #5 CANNOT decrypt post-merge telemetry!
    let _ = swarm[5].process_op(&op_m);
    let post = swarm[6].encrypt_group_mavlink(106, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    assert!(matches!(
        swarm[5].decrypt_group_mavlink(&post),
        BeeKemDecryptStatus::Rejected(_)
    ));
    for &i in &[0, 1, 2, 3, 4, 7] {
        assert!(matches!(
            swarm[i].decrypt_group_mavlink(&post),
            BeeKemDecryptStatus::Ok { sender_leaf: 6, .. }
        ));
    }
}

/// 6. Out-of-Order Causal Delivery + `BKB1` Beacon + `BKQ1` Sync Request Recovery!
#[test]
fn test_beekem_out_of_order_causal_buffer_and_beacon_sync() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBEE8, 4, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);

    let (id1, op1) = swarm[0].create_update(0, 0).unwrap();
    swarm[1].process_op(&op1).unwrap();
    let (id2, op2) = swarm[1].create_update(0, 0).unwrap();

    // UAV #3 misses op1 on ESP-NOW broadcast and receives op2 FIRST!
    let out = swarm[3].process_op(&op2).unwrap();
    assert_eq!(
        out,
        ApplyOpOutcome::MissingParents {
            op_id: id2,
            missing: vec![id1]
        }
    );
    assert_eq!(swarm[3].pending.len(), 1);

    // UAV #3 builds a 24-B BKQ1 sync request for id1, UAV #1 serves it from DAG cache!
    let req = swarm[3].build_sync_request(&id1);
    let (gid, _, wanted) = BeeKemMember::parse_sync_request(&req).unwrap();
    assert_eq!(gid, 0xBEE8);
    assert_eq!(wanted, id1);
    let cached = swarm[1].get_cached_op(&wanted).expect("Cached op1").to_vec();

    // Feeding op1 automatically drains buffered op2 in topological order!
    swarm[3].process_op(&cached).unwrap();
    assert_eq!(swarm[3].pending.len(), 0);
    assert_eq!(swarm[3].tree_hash(), swarm[1].tree_hash());

    // Verify BKB1 signed beacon fits in a single 250-B ESP-NOW frame & detects missing heads
    let beacon = swarm[1].create_beacon(0x0F);
    assert!(beacon.len() <= 250);
    let (_, missing_at_2) = swarm[2].process_beacon(&beacon).unwrap();
    assert_eq!(missing_at_2, vec![id2]);
}

/// 7. Swarm Scaling (N = 4, 8, 16) + Per-Sender Anti-Replay + Tamper Rejection.
#[test]
fn test_beekem_scaling_4_8_16_and_security() {
    for &n in &[4usize, 8, 16] {
        let (mut swarm, _, _, _) =
            create_test_beekem_swarm(0xBEE9, n, BeeKemMode::Classical, CipherSuite::ChaCha20Poly1305);
        let (_, mut op) = swarm[0].create_update(0, 0).unwrap();
        let chunks = packetize_beekem(&op);
        println!(
            "[BeeKEM Classical N={:2}] Update BKO1={} B ({} x <=250B chunks)",
            n,
            op.len(),
            chunks.len()
        );
        // Tamper 1 bit in signature -> MUST fail!
        let last = op.len() - 1;
        op[last] ^= 0x01;
        assert!(swarm[1].process_op(&op).is_err());
        op[last] ^= 0x01;

        for i in 1..n {
            swarm[i].process_op(&op).unwrap();
            assert_eq!(swarm[i].tree_hash(), swarm[0].tree_hash());
        }

        // Encrypt + Decrypt + Replay rejection
        let pkt = swarm[n - 1]
            .encrypt_group_mavlink(115, 1, &Heartbeat::new_quadrotor_active())
            .unwrap();
        assert!(matches!(
            swarm[0].decrypt_group_mavlink(&pkt),
            BeeKemDecryptStatus::Ok { .. }
        ));
        assert!(matches!(
            swarm[0].decrypt_group_mavlink(&pkt),
            BeeKemDecryptStatus::Rejected("Per-sender replay detected")
        ));
    }
}

/// 8. Phase 2 Minimalist Post-Quantum Hybrid (`ML-KEM-512 + X25519 + Rootless ek`):
///    - Verifies Rootless `mlkem_ek` saves 800 B RAM (`14 * 800 = 11,200 B` instead of `12,000 B`)
///      AND adds `0 B` extra `mlkem_ek` heap during 2-way/3-way root conflicts!
///    - Verifies strict Cross-Partition Backward Secrecy and 1-Op PQ Merge across 250-B chunks!
#[test]
fn test_pq_beekem_2way_split_backward_secrecy_rootless_ek_and_merge() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBE21, 8, BeeKemMode::PqHybrid, CipherSuite::ChaCha20Poly1305);

    // 15 nodes total in N=8; Rootless mlkem_ek stores 800 B ONLY at the 14 non-root nodes!
    for m in &swarm {
        assert_eq!(m.active_pq_ek_bytes(), 14 * 800);
    }

    let part_a = [0usize, 1, 2, 3];
    let part_b = [4usize, 5, 6, 7];

    let (_, op_a1) = swarm[0].create_update(mask_of(&part_b), 0).unwrap();
    let chunks_a1 = packetize_beekem(&op_a1);
    assert_eq!(op_a1.len(), 4276, "Rootless+SharedEph PQ Split BKO1 for N=8 should be exact 4,276 B!");
    assert_eq!(chunks_a1.len(), 18);
    broadcast_op_to(&mut swarm, &[1, 2, 3], &op_a1);

    let (_, op_b1) = swarm[4].create_update(mask_of(&part_a), 0).unwrap();
    broadcast_op_to(&mut swarm, &[5, 6, 7], &op_b1);

    let msg_a_pre = swarm[2]
        .encrypt_group_mavlink(102, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    let msg_b_pre = swarm[7]
        .encrypt_group_mavlink(107, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();

    // Exchange ops -> Root node enters 2-version Conflict Set, yet active_pq_ek_bytes stays 11,200 B (+0 B)!
    for &i in &part_a {
        let res = swarm[i].process_op(&op_b1).unwrap();
        assert!(matches!(
            res,
            ApplyOpOutcome::Applied {
                decrypted_root: false,
                root_conflicted: true,
                ..
            }
        ));
    }
    for &i in &part_b {
        let res = swarm[i].process_op(&op_a1).unwrap();
        assert!(matches!(
            res,
            ApplyOpOutcome::Applied {
                decrypted_root: false,
                root_conflicted: true,
                ..
            }
        ));
    }

    let th_conf = swarm[0].tree_hash();
    for m in &swarm {
        assert_eq!(m.tree_hash(), th_conf);
        assert!(m.root_is_conflicted());
        assert_eq!(m.active_pq_ek_bytes(), 14 * 800, "2-way root conflict adds 0 B of PQ ek!");
    }

    // Strict Cross-Partition Backward Secrecy before merge
    assert!(matches!(
        swarm[5].decrypt_group_mavlink(&msg_a_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));
    assert!(matches!(
        swarm[1].decrypt_group_mavlink(&msg_b_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));

    // Single PQ-Hybrid Merge Op collapses conflict to 1 head
    let (_, op_merge) = swarm[0].create_update(0, 0).unwrap();
    let merge_chunks = packetize_beekem(&op_merge);
    println!(
        "[PQ-Hybrid 2-Way Merge N=8] op_merge={} B ({} x <=250B chunks)",
        op_merge.len(),
        merge_chunks.len()
    );
    assert_eq!(op_merge.len(), 5098);
    assert_eq!(merge_chunks.len(), 22);

    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_merge);

    let th_merged = swarm[0].tree_hash();
    for m in &swarm {
        assert_eq!(m.tree_hash(), th_merged);
        assert!(!m.root_is_conflicted());
        assert_eq!(m.heads.len(), 1);
        assert_eq!(m.active_pq_ek_bytes(), 14 * 800);
    }

    // Post-merge bidirectional telemetry works across all 8 UAVs
    let post = swarm[6]
        .encrypt_group_mavlink(106, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    for i in 0..8 {
        if i != 6 {
            assert!(matches!(
                swarm[i].decrypt_group_mavlink(&post),
                BeeKemDecryptStatus::Ok { sender_leaf: 6, .. }
            ));
        }
    }

    // Pre-merge messages remain cryptographically unreadable across partitions AFTER merge!
    assert!(matches!(
        swarm[5].decrypt_group_mavlink(&msg_a_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));
    assert!(matches!(
        swarm[1].decrypt_group_mavlink(&msg_b_pre),
        BeeKemDecryptStatus::UnknownKey { .. }
    ));
}

/// 9. PQ-Hybrid Interleaved Split Dynamic Conflict Heap Reclaim + Double-Merge Race + CRDT Revocation!
#[test]
fn test_pq_beekem_interleaved_conflict_reclaim_double_merge_and_revocation() {
    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBE22, 8, BeeKemMode::PqHybrid, CipherSuite::Aes128Gcm);
    let evens = [0usize, 2, 4, 6];
    let odds = [1usize, 3, 5, 7];

    // Sibling leaves #0 and #1 share direct-path nodes 1 (non-root), 3 (non-root), and 7 (root)!
    let (_, op_e) = swarm[0].create_update(mask_of(&odds), 0).unwrap();
    broadcast_op_to(&mut swarm, &[2, 4, 6], &op_e);
    let (_, op_o) = swarm[1].create_update(mask_of(&evens), 0).unwrap();
    broadcast_op_to(&mut swarm, &[3, 5, 7], &op_o);

    broadcast_op_to(&mut swarm, &evens, &op_o);
    broadcast_op_to(&mut swarm, &odds, &op_e);

    // Non-root nodes 1 and 3 hold 2 concurrent versions (+1,600 B), root node 7 adds +0 B!
    assert_eq!(swarm[0].active_pq_ek_bytes(), (14 + 2) * 800);

    // Simultaneous Double-Merge Race in PQ-Hybrid (#0 and #4 both merge concurrently)
    let (_, op_m1) = swarm[0].create_update(0, 0).unwrap();
    let (_, op_m2) = swarm[4].create_update(0, 0).unwrap();
    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_m1);
    broadcast_op_to(&mut swarm, &[0, 1, 2, 3, 5, 6, 7], &op_m2);

    // Nodes 1 and 3 were pruned by op_m1 (reclaiming the +1,600 B!), while root conflict between
    // op_m1 and op_m2 is at root node 7 (+0 B) -> back to exact 14 * 800 = 11,200 B!
    assert_eq!(swarm[2].active_pq_ek_bytes(), 14 * 800);

    let pkt1 = swarm[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let pkt2 = swarm[4].encrypt_group_mavlink(104, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    for i in 0..8 {
        if i != 0 {
            assert!(matches!(swarm[i].decrypt_group_mavlink(&pkt1), BeeKemDecryptStatus::Ok { .. }));
        }
        if i != 4 {
            assert!(matches!(swarm[i].decrypt_group_mavlink(&pkt2), BeeKemDecryptStatus::Ok { .. }));
        }
    }

    // Permanent CRDT revocation of #7 also resolves the double-merge race cleanly!
    let (_, op_rev7) = swarm[2].create_update(0, 1u16 << 7).unwrap();
    for i in [0usize, 1, 3, 4, 5, 6, 7] {
        let out = swarm[i].process_op(&op_rev7).unwrap();
        if i == 7 {
            assert!(matches!(out, ApplyOpOutcome::Applied { revoked_self: true, .. }));
        }
    }
    // Revoking leaf #7 blanks leaf node 14 (-800 B) -> active_pq_ek_bytes drops to 13 * 800 = 10,400 B!
    assert_eq!(swarm[0].active_pq_ek_bytes(), 13 * 800);
}

/// 10. PQ-Hybrid Scaling (N = 4, 8, 16) + FIPS 203 ML-KEM-512 Implicit Rejection Tamper Check!
#[test]
fn test_pq_beekem_scaling_4_8_16_and_mlkem_cca2_tamper_rejection() {
    for &(n, expected_bytes, expected_chunks) in &[(4usize, 3443usize, 15usize), (8, 5082, 21), (16, 6721, 28)] {
        let (mut swarm, ed_seeds, _, _) =
            create_test_beekem_swarm(0xBE23, n, BeeKemMode::PqHybrid, CipherSuite::ChaCha20Poly1305);
        assert_eq!(swarm[0].active_pq_ek_bytes(), (2 * n - 2) * 800);

        let (_, op) = swarm[0].create_update(0, 0).unwrap();
        let chunks = packetize_beekem(&op);
        println!(
            "[BeeKEM PQ-Hybrid N={:2}] Update BKO1={} B ({} x <=250B chunks) | PQ_EK_RAM={} B",
            n,
            op.len(),
            chunks.len(),
            swarm[0].active_pq_ek_bytes()
        );
        assert_eq!(op.len(), expected_bytes);
        assert_eq!(chunks.len(), expected_chunks);

        // Forge a validly-signed BKO1 whose ML-KEM-512 ciphertext has 1 bit flipped:
        // FIPS 203 implicit rejection produces pseudorandom ss_pq -> ancestor pubkey check MUST reject!
        let mut forged = op.clone();
        let ct_flip_pos = forged.len() - 64 - 100; // inside last ML-KEM-512 ct
        forged[ct_flip_pos] ^= 0x04;
        {
            use ed25519_dalek::{Signer, SigningKey};
            use sha2::{Digest, Sha256};
            let sk0 = SigningKey::from_bytes(&ed_seeds[0]);
            let body_len = forged.len() - 64;
            let mut sh = Sha256::new();
            sh.update(b"BEEKEM-SIGN-V1");
            sh.update(&forged[..body_len]);
            let sig = sk0.sign(&sh.finalize()).to_bytes();
            forged[body_len..].copy_from_slice(&sig);
        }
        assert!(
            swarm[n - 1].process_op(&forged).is_err(),
            "Modified ML-KEM-512 ciphertext must fail CCA2 implicit-rejection + ancestor check!"
        );

        // Authentic op succeeds across all UAVs
        broadcast_op_to(&mut swarm, &(1..n).collect::<Vec<_>>(), &op);
        for i in 1..n {
            assert_eq!(swarm[i].tree_hash(), swarm[0].tree_hash());
        }
    }
}
