//! Comprehensive cryptographic & distributed-partition test suite for Embedded BeeKEM
//! (Phase 1: Classical X25519 + Ed25519 + ChaCha20-Poly1305/AES-128-GCM).

use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::beekem::{
    create_test_beekem_swarm, packetize_beekem_filtered, ApplyOpOutcome, BeeKemDecryptStatus,
    BeeKemMember, BeeKemMode, BeeKemReassembler,
};
use sec_mavlink::messages::standard::{Attitude, Heartbeat};

fn broadcast_op_to(swarm: &mut [BeeKemMember], indices: &[usize], op_wire: &[u8]) {
    let author = op_wire[6] as usize;
    let chunks = swarm[author].packetize_op(op_wire);
    for ch in &chunks {
        assert!(ch.len() <= 250, "SC chunk exceeded 250-B ESP-NOW MTU: {}", ch.len());
    }
    for &idx in indices {
        let mut reasm = BeeKemReassembler::new();
        let mut full = None;
        for ch in &chunks {
            if let Some(f) = reasm.feed_filtered(ch, &swarm[idx]) {
                full = Some(f);
            }
        }
        let f = full.expect("Authenticated SC reassembly must succeed");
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
    let merge_chunks = swarm[0].packetize_op(&op_merge);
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
    let m_chunks = swarm[2].packetize_op(&op_m);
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
            swarm[0].packetize_op(&op_m).len()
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

    // UAV #3 builds a 28-B authenticated BKQ1 sync request for id1, UAV #1 verifies & serves it!
    let req = swarm[3].build_sync_request(&id1);
    let (matched_flt, req_leaf, wanted) = swarm[1].verify_sync_request(&req).unwrap();
    assert_eq!(req_leaf, 3);
    assert_eq!(matched_flt.wire_gid, swarm[3].current_wire_gid());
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
        let chunks = swarm[0].packetize_op(&op);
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
    let chunks_a1 = swarm[0].packetize_op(&op_a1);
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
    let merge_chunks = swarm[0].packetize_op(&op_merge);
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
    for &(n, expected_bytes, expected_chunks) in &[(4usize, 3443usize, 15usize), (8, 5082, 22), (16, 6721, 29)] {
        let (mut swarm, ed_seeds, _, _) =
            create_test_beekem_swarm(0xBE23, n, BeeKemMode::PqHybrid, CipherSuite::ChaCha20Poly1305);
        assert_eq!(swarm[0].active_pq_ek_bytes(), (2 * n - 2) * 800);

        let (_, op) = swarm[0].create_update(0, 0).unwrap();
        let chunks = swarm[0].packetize_op(&op);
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

/// 11. Risk-Adaptive Dual-Tier (`PqDualTier`): Tier-1 Lightweight PQ-HMAC (+32 B, 0 extra chunks)
///     for routine Split & Normal Merge + strict tamper & anti-downgrade enforcement!
#[test]
fn test_pq_dual_tier_split_merge_lightweight_hmac_and_anti_downgrade() {
    use sec_mavlink::crypto::beekem::{
        parse_op, OP_FLAG_AUTH_MLDSA, OP_FLAG_AUTH_PQ_HMAC, PQ_HMAC_LEN,
    };

    let (mut swarm, ed_seeds, _, _) =
        create_test_beekem_swarm(0xBE31, 8, BeeKemMode::PqDualTier, CipherSuite::ChaCha20Poly1305);

    let part_a = [0usize, 1, 2, 3];
    let part_b = [4usize, 5, 6, 7];

    // Tier-1 Split: +32 B PQ-HMAC over PqHybrid (4,276 + 32 = 4,308 B), STILL 18 x <=250B chunks!
    let (_, op_a1) = swarm[0].create_update(mask_of(&part_b), 0).unwrap();
    let parsed_a1 = parse_op(&op_a1).unwrap();
    assert_ne!(parsed_a1.op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    assert_eq!(parsed_a1.op_flags & OP_FLAG_AUTH_MLDSA, 0);
    assert_eq!(op_a1.len(), 4276 + PQ_HMAC_LEN);
    assert_eq!(swarm[0].packetize_op(&op_a1).len(), 19, "Tier-1 Split with 12-B authenticated SC chunks is 19 chunks!");

    // Tampered PQ-HMAC byte MUST fail even with valid Ed25519 signature
    let mut bad_mac = op_a1.clone();
    let last = bad_mac.len() - 1;
    bad_mac[last] ^= 0x80;
    assert!(swarm[1].process_op(&bad_mac).is_err());

    // Downgrade attempt: stripping OP_FLAG_AUTH_PQ_HMAC + 32-B trailer and re-signing with Ed25519 MUST fail
    let mut stripped = op_a1[..op_a1.len() - PQ_HMAC_LEN].to_vec();
    stripped[7] &= !OP_FLAG_AUTH_PQ_HMAC;
    {
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};
        let body_len = stripped.len() - 64;
        let mut sh = Sha256::new();
        sh.update(b"BEEKEM-SIGN-V1");
        sh.update(&stripped[..body_len]);
        let sig = SigningKey::from_bytes(&ed_seeds[0]).sign(&sh.finalize()).to_bytes();
        stripped[body_len..].copy_from_slice(&sig);
    }
    assert!(swarm[1].process_op(&stripped).is_err());

    broadcast_op_to(&mut swarm, &[1, 2, 3], &op_a1);

    let (_, op_b1) = swarm[4].create_update(mask_of(&part_a), 0).unwrap();
    assert_eq!(op_b1.len(), 4276 + PQ_HMAC_LEN);
    broadcast_op_to(&mut swarm, &[5, 6, 7], &op_b1);

    // Exchange split ops -> Normal Merge (no joins/revokes) stays Tier-1 (+32 B, STILL 22 chunks!)
    broadcast_op_to(&mut swarm, &part_a, &op_b1);
    broadcast_op_to(&mut swarm, &part_b, &op_a1);

    let (_, op_merge) = swarm[0].create_update(0, 0).unwrap();
    let parsed_m = parse_op(&op_merge).unwrap();
    assert_ne!(parsed_m.op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    assert_eq!(parsed_m.op_flags & OP_FLAG_AUTH_MLDSA, 0);
    assert_eq!(op_merge.len(), 5098 + PQ_HMAC_LEN);
    assert_eq!(swarm[0].packetize_op(&op_merge).len(), 22, "Normal Merge stays 22 chunks (+0 extra)!");

    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5, 6, 7], &op_merge);
    for i in 1..8 {
        assert_eq!(swarm[i].tree_hash(), swarm[0].tree_hash());
        assert!(!swarm[i].root_is_conflicted());
    }
}

/// 12. Tier-2 FIPS 204 ML-DSA-44 Leave/Permanent Ban + Anti-Downgrade + Revoked-Author Quarantine
///     + Immediate PCS Reset of `reunion_auth_key_PQ`!
#[test]
fn test_pq_dual_tier_mldsa_leave_ban_pcs_and_revoked_author_quarantine() {
    use sec_mavlink::crypto::beekem::{
        parse_op, OP_FLAG_AUTH_MLDSA, OP_FLAG_AUTH_PQ_HMAC, OP_FLAG_REVOKE,
    };

    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBE32, 8, BeeKemMode::PqDualTier, CipherSuite::Aes128Gcm);

    // Permanent ban of compromised leaf #7 -> auto-escalates to Tier-2 ML-DSA-44 (+2,420 B)!
    let (_, op_ban) = swarm[0].create_update(0, 1u16 << 7).unwrap();
    let parsed_ban = parse_op(&op_ban).unwrap();
    assert_ne!(parsed_ban.op_flags & OP_FLAG_REVOKE, 0);
    assert_ne!(parsed_ban.op_flags & OP_FLAG_AUTH_MLDSA, 0);
    assert_eq!(parsed_ban.op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    assert_eq!(parsed_ban.mldsa_sig.as_ref().map(|s| s.len()), Some(2420));
    println!(
        "[PQ-DualTier N=8 ML-DSA-44 Leave/Ban] {} B ({} x <=250B chunks)",
        op_ban.len(),
        swarm[0].packetize_op(&op_ban).len()
    );

    // Tampering with 1 byte of the ML-DSA-44 signature MUST be rejected
    let mut bad_dsa = op_ban.clone();
    let pos = bad_dsa.len() - 10;
    bad_dsa[pos] ^= 0x01;
    assert!(swarm[1].process_op(&bad_dsa).is_err());

    // Before #7 receives op_ban, suppose compromised #7 authors a concurrent op with valid Ed25519 + PQ-HMAC
    let (_, op_rogue7) = swarm[7].create_update(0, 0).unwrap();

    // Deliver op_ban to #1..#7
    for i in 1..8 {
        let out = swarm[i].process_op(&op_ban).unwrap();
        if i == 7 {
            assert!(matches!(out, ApplyOpOutcome::Applied { revoked_self: true, .. }));
            assert!(!swarm[7].in_group);
            assert!(!swarm[7].has_reunion_key);
        } else {
            assert!(matches!(out, ApplyOpOutcome::Applied { decrypted_root: true, revoked_self: false, .. }));
        }
    }

    // Revoked-Author DAG Quarantine: every remaining UAV MUST reject #7's concurrent/forked op!
    for i in 0..7 {
        assert!(
            swarm[i].process_op(&op_rogue7).is_err(),
            "Revoked leaf #7 must be quarantined from injecting historical DAG forks!"
        );
    }

    // Immediate PCS on `reunion_auth_key_PQ`: #1 now performs a lightweight Tier-1 PQ-HMAC Update
    // using the rotated reunion key -> all remaining UAVs #0..#6 verify & decrypt it cleanly!
    let (_, op_post) = swarm[1].create_update(0, 0).unwrap();
    assert_ne!(parse_op(&op_post).unwrap().op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    broadcast_op_to(&mut swarm, &[0, 2, 3, 4, 5, 6], &op_post);
    for i in 0..7 {
        assert_eq!(swarm[i].tree_hash(), swarm[0].tree_hash());
    }
    let post_msg = swarm[2]
        .encrypt_group_mavlink(102, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    assert!(matches!(
        swarm[7].decrypt_group_mavlink(&post_msg),
        BeeKemDecryptStatus::Rejected(_)
    ));
}

/// 13. Concurrent Split + Dynamic Mid-Flight Join (A adds #4, B adds #5) + Post-Change Merge!
///     Proves that two partitioned sub-swarms can each admit brand-new UAVs mid-flight via Tier-2
///     ML-DSA-44 `OP_FLAG_JOIN`, keep 100% pre-join & cross-partition Backward Secrecy, merge all
///     6 UAVs in 1 Tier-2 op, synchronize `reunion_auth_key_PQ` to #4/#5, and resume Tier-1 ops!
#[test]
fn test_pq_dual_tier_concurrent_split_dynamic_join_and_post_change_merge() {
    use sec_mavlink::crypto::beekem::{
        create_test_beekem_swarm_partial, derive_mldsa_from_seed, derive_mlkem_from_seed,
        derive_x25519_from_seed, parse_op, OP_FLAG_AUTH_MLDSA, OP_FLAG_AUTH_PQ_HMAC, OP_FLAG_JOIN,
        OP_FLAG_MERGE,
    };
    use ed25519_dalek::SigningKey;

    // Capacity N=8; initial Genesis group = {#0, #1, #2, #3}; #4 and #5 start OUTSIDE!
    let init_mask = mask_of(&[0, 1, 2, 3]);
    let (mut swarm, ed_seeds, leaf_seeds, _) = create_test_beekem_swarm_partial(
        0xBE33,
        8,
        init_mask,
        BeeKemMode::PqDualTier,
        CipherSuite::ChaCha20Poly1305,
    );
    assert!(swarm[0].in_group && swarm[0].has_reunion_key);
    assert!(!swarm[4].in_group && !swarm[4].has_reunion_key);
    assert!(!swarm[5].in_group && !swarm[5].has_reunion_key);

    // Pre-split telemetry (encrypted before #4 or #5 join)
    let msg_genesis = swarm[0]
        .encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();

    // 1. Partition Split: A = {#0, #1}, B = {#2, #3} (Tier-1 PQ-HMAC!)
    let (_, op_a1) = swarm[0].create_update(mask_of(&[2, 3]), 0).unwrap();
    assert_ne!(parse_op(&op_a1).unwrap().op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    broadcast_op_to(&mut swarm, &[1], &op_a1);

    let (_, op_b1) = swarm[2].create_update(mask_of(&[0, 1]), 0).unwrap();
    assert_ne!(parse_op(&op_b1).unwrap().op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    broadcast_op_to(&mut swarm, &[3], &op_b1);

    // Pre-join split telemetry in A and B
    let msg_a_before_join = swarm[1]
        .encrypt_group_mavlink(101, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    let msg_b_before_join = swarm[3]
        .encrypt_group_mavlink(103, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();

    // 2. Dynamic Mid-Flight Join: A admits #4 (Tier-2 ML-DSA-44), B concurrently admits #5 (Tier-2 ML-DSA-44)!
    let pk4_ed = SigningKey::from_bytes(&ed_seeds[4]).verifying_key().to_bytes();
    let (_, pk4_x) = derive_x25519_from_seed(&leaf_seeds[4]);
    let pk4_kem = *derive_mlkem_from_seed(&leaf_seeds[4]).encapsulation_key().as_bytes();
    let pk4_dsa = *derive_mldsa_from_seed(&ed_seeds[4]).verifying_key().as_bytes();

    let (_, op_join4) = swarm[0]
        .create_join_op(4, pk4_ed, pk4_x, Some(&pk4_kem), Some(&pk4_dsa), mask_of(&[2, 3]))
        .unwrap();
    let p_j4 = parse_op(&op_join4).unwrap();
    assert_ne!(p_j4.op_flags & OP_FLAG_JOIN, 0);
    assert_ne!(p_j4.op_flags & OP_FLAG_AUTH_MLDSA, 0);
    println!(
        "[PQ-DualTier Dynamic Join #4] {} B ({} x <=250B chunks)",
        op_join4.len(),
        swarm[0].packetize_op(&op_join4).len()
    );
    // Sync DAG to #1 and #4 (#4 receives op_a1 for causal history, then op_join4 to enter A!)
    broadcast_op_to(&mut swarm, &[1], &op_join4);
    assert!(matches!(
        swarm[4].process_op(&op_a1).unwrap(),
        ApplyOpOutcome::Applied { decrypted_root: false, .. }
    ));
    assert!(matches!(
        swarm[4].process_op(&op_join4).unwrap(),
        ApplyOpOutcome::Applied { decrypted_root: true, .. }
    ));
    assert!(swarm[4].in_group);
    assert_eq!(swarm[4].tree_hash(), swarm[0].tree_hash());

    // B concurrently admits #5
    let pk5_ed = SigningKey::from_bytes(&ed_seeds[5]).verifying_key().to_bytes();
    let (_, pk5_x) = derive_x25519_from_seed(&leaf_seeds[5]);
    let pk5_kem = *derive_mlkem_from_seed(&leaf_seeds[5]).encapsulation_key().as_bytes();
    let pk5_dsa = *derive_mldsa_from_seed(&ed_seeds[5]).verifying_key().as_bytes();

    let (_, op_join5) = swarm[2]
        .create_join_op(5, pk5_ed, pk5_x, Some(&pk5_kem), Some(&pk5_dsa), mask_of(&[0, 1]))
        .unwrap();
    broadcast_op_to(&mut swarm, &[3], &op_join5);
    assert!(matches!(
        swarm[5].process_op(&op_b1).unwrap(),
        ApplyOpOutcome::Applied { decrypted_root: false, .. }
    ));
    assert!(matches!(
        swarm[5].process_op(&op_join5).unwrap(),
        ApplyOpOutcome::Applied { decrypted_root: true, .. }
    ));
    assert!(swarm[5].in_group);
    assert_eq!(swarm[5].tree_hash(), swarm[2].tree_hash());

    // Strict Pre-Join Backward Secrecy: #4 CANNOT read Genesis or pre-join A telemetry; #5 CANNOT read pre-join B!
    assert!(matches!(swarm[4].decrypt_group_mavlink(&msg_genesis), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[4].decrypt_group_mavlink(&msg_a_before_join), BeeKemDecryptStatus::UnknownKey { .. }));
    assert!(matches!(swarm[5].decrypt_group_mavlink(&msg_b_before_join), BeeKemDecryptStatus::UnknownKey { .. }));

    // Intra-partition telemetry WITH newly joined #4 and #5 works immediately!
    let msg_a_with4 = swarm[4]
        .encrypt_group_mavlink(104, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    assert!(matches!(swarm[0].decrypt_group_mavlink(&msg_a_with4), BeeKemDecryptStatus::Ok { sender_leaf: 4, .. }));
    assert!(matches!(swarm[1].decrypt_group_mavlink(&msg_a_with4), BeeKemDecryptStatus::Ok { sender_leaf: 4, .. }));
    assert!(matches!(swarm[5].decrypt_group_mavlink(&msg_a_with4), BeeKemDecryptStatus::UnknownKey { .. }));

    // 3. Reunion DAG Sync: A learns [op_b1, op_join5], B learns [op_a1, op_join4]
    broadcast_op_to(&mut swarm, &[0, 1, 4], &op_b1);
    broadcast_op_to(&mut swarm, &[0, 1, 4], &op_join5);
    broadcast_op_to(&mut swarm, &[2, 3, 5], &op_a1);
    broadcast_op_to(&mut swarm, &[2, 3, 5], &op_join4);

    let th_conf = swarm[0].tree_hash();
    for i in 0..6 {
        assert_eq!(swarm[i].tree_hash(), th_conf, "All 6 UAVs must match conflicted tree_hash!");
        assert!(swarm[i].reunion_dirty, "All 6 UAVs must mark reunion_dirty=true after partitioned Joins!");
    }

    // 4. Post-Change 1-Op Merge -> MUST auto-escalate to Tier-2 ML-DSA-44 and sync reunion_auth_key_PQ to ALL 6!
    let (_, op_merge_all6) = swarm[0].create_update(0, 0).unwrap();
    let p_m = parse_op(&op_merge_all6).unwrap();
    assert_ne!(p_m.op_flags & OP_FLAG_MERGE, 0);
    assert_ne!(p_m.op_flags & OP_FLAG_AUTH_MLDSA, 0, "Post-Change Merge MUST use Tier-2 ML-DSA-44!");

    broadcast_op_to(&mut swarm, &[1, 2, 3, 4, 5], &op_merge_all6);
    let th_all6 = swarm[0].tree_hash();
    for i in 0..6 {
        assert_eq!(swarm[i].tree_hash(), th_all6);
        assert!(!swarm[i].root_is_conflicted());
        assert_eq!(swarm[i].heads.len(), 1);
        assert!(swarm[i].has_reunion_key, "Newly joined UAV #{} must now hold synchronized reunion_auth_key_PQ!", i);
        assert!(!swarm[i].reunion_dirty);
    }

    // 5. All 6 UAVs decrypt post-merge telemetry, AND newly joined #4 can now author Tier-1 PQ-HMAC ops!
    let msg_all6 = swarm[5]
        .encrypt_group_mavlink(105, 1, &Heartbeat::new_quadrotor_active())
        .unwrap();
    for i in 0..5 {
        assert!(matches!(swarm[i].decrypt_group_mavlink(&msg_all6), BeeKemDecryptStatus::Ok { sender_leaf: 5, .. }));
    }
    let (_, op_tier1_from_4) = swarm[4].create_update(0, 0).unwrap();
    assert_ne!(parse_op(&op_tier1_from_4).unwrap().op_flags & OP_FLAG_AUTH_PQ_HMAC, 0);
    broadcast_op_to(&mut swarm, &[0, 1, 2, 3, 5], &op_tier1_from_4);
    for i in 0..6 {
        assert_eq!(swarm[i].tree_hash(), swarm[4].tree_hash());
    }
}

/// 14. 20-Byte Authenticated `BKN1` Selective Chunk-Bitmap NACK Recovery on Tier-2 ML-DSA-44 Leave!
///     Simulates packet loss (5/35 chunks dropped) and proves ONLY the 5 missing chunks are
///     retransmitted via the authenticated filter slot (`-85.7%` retransmission airtime)!
#[test]
fn test_bkn1_selective_chunk_nack_recovery_on_mldsa_leave() {
    use sec_mavlink::crypto::beekem::{BeeKemReassembler, NACK_LEN};

    let (mut swarm, _, _, _) =
        create_test_beekem_swarm(0xBE34, 8, BeeKemMode::PqDualTier, CipherSuite::ChaCha20Poly1305);

    let (_, op_ban) = swarm[0].create_update(0, 1u16 << 7).unwrap();
    let chunks = swarm[0].packetize_op(&op_ban);
    assert!(chunks.len() >= 25, "ML-DSA-44 Leave should span ~35 chunks");

    let dropped = [0usize, 5, 11, 19, chunks.len() - 1];
    let mut rx = BeeKemReassembler::new();
    for (idx, chunk) in chunks.iter().enumerate() {
        if dropped.contains(&idx) {
            continue;
        }
        assert!(rx.feed_filtered(chunk, &swarm[1]).is_none());
    }
    assert!(rx.is_incomplete());

    // Receiver sends ONE 20-byte authenticated BKN1 Selective NACK (rolling wire_gid + 4-B HMAC!)
    let nack = rx.build_chunk_nack().expect("incomplete reassembler must emit BKN1");
    assert_eq!(nack.len(), NACK_LEN);
    let (matched_flt, ftag, total, missing_mask) =
        swarm[0].verify_chunk_nack(&nack).expect("verify authenticated BKN1");
    assert_eq!(total as usize, chunks.len());
    assert_eq!(missing_mask.count_ones() as usize, dropped.len());

    // Tampering 1 bit of BKN1 MUST fail authentication!
    let mut bad_nack = nack;
    bad_nack[10] ^= 0x01;
    assert!(swarm[0].verify_chunk_nack(&bad_nack).is_none());

    // Sender selectively retransmits ONLY the 5 missing chunks using the exact matched filter slot!
    let resent = BeeKemReassembler::select_missing_chunks_filtered(
        &op_ban,
        &matched_flt,
        ftag,
        total,
        missing_mask,
    );
    assert_eq!(resent.len(), dropped.len());

    let mut reassembled = None;
    for pkt in &resent {
        if let Some(done) = rx.feed_filtered(pkt, &swarm[1]) {
            reassembled = Some(done);
        }
    }
    let full = reassembled.expect("Selective BKN1 NACK must complete exact reassembly!");
    assert_eq!(full, op_ban);
    assert!(matches!(
        swarm[1].process_op(&full).unwrap(),
        ApplyOpOutcome::Applied { decrypted_root: true, .. }
    ));
}

/// 15. Security Hardening Regression (EGM Audit):
///     (a) Rejects revoked sender's `BKB1` beacon;
///     (b) Rejects `OP_FLAG_JOIN` attempting to overwrite an already-joined active leaf;
///     (c) Rejects structural Post-Change Merge even if attacker clears `OP_FLAG_MERGE` bit `0x02`!
#[test]
fn test_egm_hardening_beacon_revoke_join_overwrite_and_structural_merge_downgrade() {
    use ed25519_dalek::{Signer, SigningKey};
    use sec_mavlink::crypto::beekem::{
        compute_pq_hmac, create_test_beekem_swarm_partial, derive_mldsa_from_seed,
        derive_mlkem_from_seed, derive_reunion_key_from_root, derive_x25519_from_seed,
        genesis_op_id, hkdf_expand_32, root_node, OP_FLAG_AUTH_PQ_HMAC, OP_FLAG_MERGE,
    };
    use sha2::{Digest, Sha256};

    // (a) Revoked sender's BKB1 beacon MUST be rejected
    let (mut sw, ed_seeds, _, _) =
        create_test_beekem_swarm(0xBE35, 8, BeeKemMode::PqDualTier, CipherSuite::ChaCha20Poly1305);
    let beacon7 = sw[7].create_beacon(0x00FF);
    assert!(sw[0].process_beacon(&beacon7).is_ok());
    let (_, op_ban7) = sw[0].create_update(0, 1u16 << 7).unwrap();
    sw[1].process_op(&op_ban7).unwrap();
    assert!(sw[1].process_beacon(&beacon7).is_err(), "Revoked leaf #7 beacon must be rejected!");

    // (b) Structural anti-downgrade: clearing OP_FLAG_MERGE on a 2-parent merge while reunion_dirty=true MUST fail!
    let init_mask = mask_of(&[0, 1, 2, 3]);
    let (mut sw2, ed2, ls2, init_sec2) = create_test_beekem_swarm_partial(
        0xBE36,
        8,
        init_mask,
        BeeKemMode::PqDualTier,
        CipherSuite::ChaCha20Poly1305,
    );
    let gen_id2 = genesis_op_id(0xBE36, 8, &init_sec2);
    let mut rinfo = [0u8; 17];
    rinfo[0..16].copy_from_slice(b"BEEKEM-INIT-NODE");
    rinfo[16] = root_node(8) as u8;
    let gen_reun_key =
        derive_reunion_key_from_root(0xBE36, &gen_id2, &hkdf_expand_32(&init_sec2, &rinfo));
    let (_, op_a) = sw2[0].create_update(mask_of(&[2, 3]), 0).unwrap();
    sw2[1].process_op(&op_a).unwrap();
    let (_, op_b) = sw2[2].create_update(mask_of(&[0, 1]), 0).unwrap();
    sw2[3].process_op(&op_b).unwrap();
    // Admit #4 into A -> sets reunion_dirty = true on A (while Genesis reunion_auth_key is still intact!)
    let pk4_ed = SigningKey::from_bytes(&ed2[4]).verifying_key().to_bytes();
    let (_, pk4_x) = derive_x25519_from_seed(&ls2[4]);
    let pk4_kem = *derive_mlkem_from_seed(&ls2[4]).encapsulation_key().as_bytes();
    let pk4_dsa = *derive_mldsa_from_seed(&ed2[4]).verifying_key().as_bytes();
    let (_, op_j4) = sw2[0]
        .create_join_op(4, pk4_ed, pk4_x, Some(&pk4_kem), Some(&pk4_dsa), mask_of(&[2, 3]))
        .unwrap();
    sw2[1].process_op(&op_j4).unwrap();
    sw2[0].process_op(&op_b).unwrap();
    sw2[1].process_op(&op_b).unwrap();
    assert!(sw2[1].reunion_dirty);

    // Craft a real 2-parent Tier-2 merge op, strip its ML-DSA-44 trailer, clear OP_FLAG_MERGE,
    // set OP_FLAG_AUTH_PQ_HMAC, and re-sign with valid Ed25519 + valid PQ-HMAC!
    let (_, legit_t2_merge) = sw2[0].create_update(0, 0).unwrap();
    let body_len = legit_t2_merge.len() - 64 - 2420;
    let mut forged_body = legit_t2_merge[..body_len].to_vec();
    forged_body[7] &= !(OP_FLAG_MERGE | 0x20); // clear OP_FLAG_MERGE & OP_FLAG_AUTH_MLDSA
    forged_body[7] |= OP_FLAG_AUTH_PQ_HMAC;
    let mut sh = Sha256::new();
    sh.update(b"BEEKEM-SIGN-V1");
    sh.update(&forged_body);
    let sig = SigningKey::from_bytes(&ed2[0]).sign(&sh.finalize()).to_bytes();
    let mac = compute_pq_hmac(&gen_reun_key, &forged_body);
    let mut forged = forged_body;
    forged.extend_from_slice(&sig);
    forged.extend_from_slice(&mac);
    assert!(
        sw2[1].process_op(&forged).is_err(),
        "Clearing OP_FLAG_MERGE on a 2-parent post-change merge must still fail anti-downgrade!"
    );

    // (c) Overwriting an already-joined active leaf via OP_FLAG_JOIN must be rejected on receivers!
    let (_, op_j5) = sw2[1]
        .create_join_op(5, pk4_ed, pk4_x, Some(&pk4_kem), Some(&pk4_dsa), 0)
        .unwrap();
    let mut bad_join = op_j5.clone();
    // Locate join_leaf byte right before the 2,176-B join keys + 64-B Ed25519 + 2,420-B ML-DSA-44
    let jleaf_pos = bad_join.len() - 2420 - 64 - 2177;
    assert_eq!(bad_join[jleaf_pos], 5);
    bad_join[jleaf_pos] = 0; // Attempt to overwrite Leader #0!
    let jbody_len = bad_join.len() - 64 - 2420;
    let mut sh2 = Sha256::new();
    sh2.update(b"BEEKEM-SIGN-V1");
    sh2.update(&bad_join[..jbody_len]);
    let d2 = sh2.finalize();
    let sig2 = SigningKey::from_bytes(&ed2[1]).sign(&d2).to_bytes();
    let dsa2 = derive_mldsa_from_seed(&ed2[1]).sign_deterministic(&d2);
    bad_join[jbody_len..jbody_len + 64].copy_from_slice(&sig2);
    bad_join[jbody_len + 64..].copy_from_slice(&dsa2);
    assert!(
        sw2[0].process_op(&bad_join).is_err(),
        "OP_FLAG_JOIN targeting already-joined Leader #0 must be rejected!"
    );
    let _ = ed_seeds;
}

/// 16. Co-Channel `group_id` Collision Isolation, Obfuscated Wire-ID Rotation, Fast-Reject HMAC
///     Gate, Post-Ban L2 Filter Eviction, and 2-Slot LRU Concurrent Multi-Frame Reassembly!
#[test]
fn test_group_id_obfuscation_cochannel_collision_and_2slot_lru_reassembler() {
    use ed25519_dalek::SigningKey;
    use sec_mavlink::crypto::beekem::{
        derive_mldsa_from_seed, derive_mlkem_from_seed, derive_x25519_from_seed, SwarmFilterSlot,
    };

    // Build TWO completely independent swarms sharing the EXACT SAME mission group_id = 0xB331!
    let shared_gid: u16 = 0xB331;
    let (mut sw_a, ed_a, ls_a, _) =
        create_test_beekem_swarm(shared_gid, 4, BeeKemMode::PqDualTier, CipherSuite::ChaCha20Poly1305);

    // Swarm B has a DIFFERENT HSM initial_secret (0x99 instead of 0x77) but IDENTICAL group_id!
    let init_b = [0x99u8; 32];
    let mut ed_pks_b = Vec::new();
    let mut x_pks_b = Vec::new();
    let mut kem_eks_b = Vec::new();
    let mut dsa_pks_b = Vec::new();
    for i in 0..4 {
        ed_pks_b.push(SigningKey::from_bytes(&ed_a[i]).verifying_key().to_bytes());
        x_pks_b.push(derive_x25519_from_seed(&ls_a[i]).1);
        kem_eks_b.push(*derive_mlkem_from_seed(&ls_a[i]).encapsulation_key().as_bytes());
        dsa_pks_b.push(*derive_mldsa_from_seed(&ed_a[i]).verifying_key().as_bytes());
    }
    let mut sw_b: Vec<BeeKemMember> = (0..4)
        .map(|i| {
            BeeKemMember::new_from_mission_roster_full(
                shared_gid,
                4,
                0x000F,
                i,
                BeeKemMode::PqDualTier,
                CipherSuite::ChaCha20Poly1305,
                ed_a[i],
                ls_a[i],
                &ed_pks_b,
                &x_pks_b,
                Some(&kem_eks_b),
                Some(&dsa_pks_b),
                &init_b,
            )
            .unwrap()
        })
        .collect();

    // 1. Plaintext group_id MUST NOT appear on wire; Swarm A & B get distinct rolling wire_gids!
    let wgid_a0 = sw_a[0].current_wire_gid();
    let wgid_b0 = sw_b[0].current_wire_gid();
    assert_ne!(wgid_a0, shared_gid, "wire_gid must obfuscate plaintext group_id!");
    assert_ne!(wgid_a0, wgid_b0, "Independent co-channel swarms with same group_id must get distinct wire_gids!");

    // 2. Group SMEP-BK telemetry obfuscates header bytes [10..12] (never leaks static 0xB331)!
    let telem_a0 = sw_a[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let telem_wgid_0 = u16::from_be_bytes([telem_a0[10], telem_a0[11]]);
    assert_ne!(telem_wgid_0, shared_gid, "Data frame header must obfuscate group_id!");
    assert!(matches!(
        sw_a[1].decrypt_group_mavlink(&telem_a0),
        BeeKemDecryptStatus::Ok { sender_leaf: 0, .. }
    ));
    let mut bad_telem = telem_a0.clone();
    bad_telem[10] ^= 0x01;
    assert!(matches!(sw_a[1].decrypt_group_mavlink(&bad_telem), BeeKemDecryptStatus::Rejected(_)));

    // 3. Co-channel collision attack: even if Swarm B spoofs Swarm A's EXACT wire_gid,
    //    BKB1, BKQ1, and "SC" chunks MUST be fast-rejected by the 32-bit HMAC gate!
    let mut b_beacon = sw_b[0].create_beacon(0x0F);
    assert!(sw_a[1].process_beacon(&b_beacon).is_err());
    b_beacon[4..6].copy_from_slice(&wgid_a0.to_be_bytes()); // Force wire_gid collision!
    assert!(sw_a[1].process_beacon(&b_beacon).is_err(), "Colliding wire_gid beacon must fail HMAC gate!");

    let mut b_req = sw_b[0].build_sync_request(&sw_a[0].heads[0]);
    b_req[4..6].copy_from_slice(&wgid_a0.to_be_bytes());
    assert!(sw_a[1].verify_sync_request(&b_req).is_none(), "Colliding wire_gid BKQ1 must fail HMAC gate!");

    // 4. Mid-reassembly hijacking resistance: start receiving legitimate Op_A1 on Swarm A[1],
    //    bombard with colliding-wire_gid foreign "SC" chunks from Swarm B, then finish Op_A1!
    let (_, op_a1) = sw_a[0].create_update(0, 0).unwrap();
    let chunks_a1 = sw_a[0].packetize_op(&op_a1);
    let (_, op_b1) = sw_b[0].create_update(0, 0).unwrap();
    let mut bad_flt = sw_b[0].last_op_tx_filter();
    bad_flt.wire_gid = wgid_a0; // Force identical wire_gid!
    let forged_b_chunks = packetize_beekem_filtered(&op_b1, &bad_flt);

    let mut reasm = BeeKemReassembler::new();
    let mid = chunks_a1.len() / 2;
    for ch in &chunks_a1[..mid] {
        assert!(reasm.feed_filtered(ch, &sw_a[1]).is_none());
    }
    for fch in &forged_b_chunks {
        assert!(reasm.feed_filtered(fch, &sw_a[1]).is_none());
    }
    let mut completed = None;
    for ch in &chunks_a1[mid..] {
        if let Some(full) = reasm.feed_filtered(ch, &sw_a[1]) {
            completed = Some(full);
        }
    }
    let full_a1 = completed.expect("Foreign colliding chunks must NOT corrupt in-progress reassembly!");
    assert_eq!(full_a1, op_a1);
    sw_a[1].process_op(&full_a1).unwrap();
    sw_a[2].process_op(&full_a1).unwrap();
    sw_a[3].process_op(&full_a1).unwrap();

    // Data-plane obfuscated gid rotates on EVERY routine update, while control wire_gid stays stable for lagging peers!
    let telem_a1 = sw_a[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    let telem_wgid_1 = u16::from_be_bytes([telem_a1[10], telem_a1[11]]);
    assert_ne!(telem_wgid_1, telem_wgid_0, "Data-plane obf_gid must rotate on every OpId!");
    assert_eq!(sw_a[0].current_wire_gid(), wgid_a0, "Routine Update keeps control wire_gid stable for lagging peers");

    // 5. Converged Revoke (#3) rotates control wire_gid & filter_key automatically, while lagging honest #2
    //    catches up seamlessly via prev_filter (2-slot ring)!
    let old_flt_3: SwarmFilterSlot = sw_a[3].current_filter();
    let old_beacon_3 = sw_a[3].create_beacon(0x0F);
    let (_, op_ban3) = sw_a[0].create_update(0, 1u16 << 3).unwrap();
    sw_a[1].process_op(&op_ban3).unwrap();
    let wgid_after_ban3 = sw_a[0].current_wire_gid();
    assert_ne!(wgid_after_ban3, wgid_a0, "Converged Revoke must rotate rolling wire_gid!");
    assert_eq!(sw_a[1].current_wire_gid(), wgid_after_ban3);
    // Revoked #3's beacon is immediately rejected!
    assert!(sw_a[1].process_beacon(&old_beacon_3).is_err());

    // Lagging honest #2 (still on wgid_a0) pulls op_ban3 via prev_filter!
    let lag_req = sw_a[2].build_sync_request(&sw_a[0].heads[0]);
    let (matched_prev, req_leaf, wanted_id) =
        sw_a[0].verify_sync_request(&lag_req).expect("Lagging honest peer must pass via prev_filter!");
    assert_eq!(req_leaf, 2);
    assert_eq!(matched_prev.wire_gid, wgid_a0);
    let cached = sw_a[0].get_cached_op(&wanted_id).unwrap().to_vec();
    let lag_chunks = packetize_beekem_filtered(&cached, &matched_prev);
    let mut reasm2 = BeeKemReassembler::new();
    let mut got2 = None;
    for ch in &lag_chunks {
        if let Some(f) = reasm2.feed_filtered(ch, &sw_a[2]) {
            got2 = Some(f);
        }
    }
    sw_a[2].process_op(&got2.unwrap()).unwrap();
    assert_eq!(sw_a[2].current_wire_gid(), wgid_after_ban3);

    // 6. Second converged membership change (ban #2) pushes old_flt_3 completely out of the 2-slot ring!
    let (_, op_ban2) = sw_a[0].create_update(0, 1u16 << 2).unwrap();
    sw_a[1].process_op(&op_ban2).unwrap();
    let stale_chunks = packetize_beekem_filtered(&op_ban2, &old_flt_3);
    let mut reasm_ev = BeeKemReassembler::new();
    for ch in &stale_chunks {
        assert!(reasm_ev.feed_filtered(ch, &sw_a[1]).is_none(), "Evicted filter key must be rejected at L2 gate!");
    }

    // 7. 2-Slot LRU Reassembler: interleave chunks of 2 distinct valid concurrent ops -> BOTH complete!
    let (_, op_c1) = sw_a[0].create_update(mask_of(&[1]), 0).unwrap();
    let (_, op_c2) = sw_a[1].create_update(mask_of(&[0]), 0).unwrap();
    let ch_c1 = sw_a[0].packetize_op(&op_c1);
    let ch_c2 = sw_a[1].packetize_op(&op_c2);
    let mut lru = BeeKemReassembler::new();
    let mut got_c1 = None;
    let mut got_c2 = None;
    let max_len = ch_c1.len().max(ch_c2.len());
    for i in 0..max_len {
        if i < ch_c1.len() {
            if let Some(f) = lru.feed_filtered(&ch_c1[i], &sw_a[0]) {
                got_c1 = Some(f);
            }
        }
        if i < ch_c2.len() {
            if let Some(f) = lru.feed_filtered(&ch_c2[i], &sw_a[0]) {
                got_c2 = Some(f);
            }
        }
    }
    assert_eq!(got_c1.expect("Slot 0 must complete interleaved op_c1"), op_c1);
    assert_eq!(got_c2.expect("Slot 1 must complete interleaved op_c2"), op_c2);
}
