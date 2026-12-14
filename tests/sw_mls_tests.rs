//! Comprehensive SW-MLS (Sliding-Window Post-Quantum TreeKEM) Regression & Security Test Suite.

use sec_mavlink::crypto::aead::CipherSuite;
use sec_mavlink::crypto::sw_mls::{
    create_test_swarm, packetize_sw_mls, GroupDecryptStatus, SwMlsMode, SwMlsReassembler,
    CATCHUP_REQ_LEN, CATCHUP_REQ_PQFULL_LEN, CATCHUP_RESP_CL_LEN, CATCHUP_RESP_PQFULL_LEN,
    CATCHUP_RESP_PQ_LEN, EVICTED_NACK_LEN,
};
use sec_mavlink::messages::standard::{Attitude, Heartbeat};

#[test]
fn test_sliding_window_epoch6_vs_epoch4_zero_rtt_bidirectional() {
    // User's exact scenario: W = 3, UAV-A advances to Epoch 6 while UAV-B stays at Epoch 4!
    let (mut swarm, _, _, _) = create_test_swarm(0x4201, 8, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);

    // Advance whole swarm to Anchor Epoch 4 via Anchor Commit + 3 commits/steps:
    // Anchor 0 -> Anchor 1 -> Anchor 2 -> Anchor 3 -> Anchor 4
    for _ in 0..4 {
        let commit = swarm[0].create_commit(None).expect("anchor commit");
        for m in swarm.iter_mut().skip(1) {
            m.process_commit(&commit).expect("peer process commit");
        }
    }
    assert_eq!(swarm[0].epoch, 4);
    assert_eq!(swarm[0].anchor_epoch, 4);
    assert_eq!(swarm[3].epoch, 4);

    // Now UAV-0 (and peers 1,2) soft-advance twice to Epoch 6 (within anchor=4, W=3 -> 6-4=2 < 3)
    // while UAV-3 lags at Epoch 4!
    swarm[0].advance_soft_epoch().unwrap(); // epoch 5
    swarm[0].advance_soft_epoch().unwrap(); // epoch 6
    assert_eq!(swarm[0].epoch, 6);
    assert_eq!(swarm[3].epoch, 4);

    // Direction 1: UAV-3 (Epoch 4) sends telemetry -> UAV-0 (Epoch 6) decrypts immediately via W=3 ring!
    let hb = Heartbeat::new_quadrotor_active();
    let pkt_ep4 = swarm[3].encrypt_group_mavlink(103, 1, &hb).unwrap();
    match swarm[0].decrypt_group_mavlink(&pkt_ep4) {
        GroupDecryptStatus::Ok { epoch, sender_leaf, soft_ratcheted, .. } => {
            assert_eq!(epoch, 4);
            assert_eq!(sender_leaf, 3);
            assert!(!soft_ratcheted);
        }
        other => panic!("Expected Ok for Epoch 4 -> Epoch 6, got {:?}", other),
    }

    // Direction 2: UAV-0 (Epoch 6) sends NEW telemetry -> UAV-3 (lagging at Epoch 4) auto soft-ratchets in 0 RTT!
    let att = Attitude {
        time_boot_ms: 1234,
        roll: 0.1,
        pitch: -0.2,
        yaw: 1.5,
        rollspeed: 0.01,
        pitchspeed: 0.02,
        yawspeed: 0.03,
    };
    let pkt_ep6 = swarm[0].encrypt_group_mavlink(100, 1, &att).unwrap();
    match swarm[3].decrypt_group_mavlink(&pkt_ep6) {
        GroupDecryptStatus::Ok { epoch, sender_leaf, soft_ratcheted, .. } => {
            assert_eq!(epoch, 6);
            assert_eq!(sender_leaf, 0);
            assert!(soft_ratcheted);
            assert_eq!(swarm[3].epoch, 6);
            // UAV-3 STILL retains Epochs 4, 5, 6 in its ring!
            assert_eq!(swarm[3].active_epochs(), vec![4, 5, 6]);
        }
        other => panic!("Expected 0-RTT soft ratchet Ok for Epoch 6 -> Epoch 4, got {:?}", other),
    }

    // Replaying the exact same Epoch 6 packet to UAV-3 MUST be rejected!
    assert!(matches!(
        swarm[3].decrypt_group_mavlink(&pkt_ep6),
        GroupDecryptStatus::Rejected(_)
    ));
}

#[test]
fn test_hard_evict_instant_pcs_and_4chunk_targeted_catchup() {
    let (mut swarm, _, _, _) = create_test_swarm(0x4202, 8, SwMlsMode::PqHybrid, CipherSuite::Aes128Gcm, 3);

    // Advance everyone cleanly to Epoch 1 first
    let c1 = swarm[0].create_commit(None).unwrap();
    for m in swarm.iter_mut().skip(1) {
        m.process_commit(&c1).unwrap();
    }

    // Compromise detected on UAV-5! Leader issues HARD_EVICT(5) -> jumps to Anchor Epoch 2.
    // Suppose healthy UAV-3 MISSED the broadcast commit (RF packet loss!), while UAV-1 received it.
    let hard_commit = swarm[0].create_commit(Some(5)).unwrap();
    swarm[1].process_commit(&hard_commit).unwrap();

    // 1. Evicted UAV-5 tries to process HARD_EVICT -> MUST fail and be evicted!
    assert!(swarm[5].process_commit(&hard_commit).is_err());

    // 2. Leader sends telemetry at Epoch 2 (Anchor 2).
    let pkt_ep2 = swarm[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    // UAV-1 (in sync) decrypts cleanly
    assert!(matches!(swarm[1].decrypt_group_mavlink(&pkt_ep2), GroupDecryptStatus::Ok { epoch: 2, .. }));
    // Evicted UAV-5 CANNOT decrypt Epoch 2 (instant 0-epoch PCS!)
    assert!(!matches!(swarm[5].decrypt_group_mavlink(&pkt_ep2), GroupDecryptStatus::Ok { .. }));

    // 3. Healthy lagging UAV-3 (still at Epoch 1, Anchor 1) sees Epoch 2 / Anchor 2 -> NeedsCatchUp!
    assert_eq!(
        swarm[3].decrypt_group_mavlink(&pkt_ep2),
        GroupDecryptStatus::NeedsCatchUp { pkt_epoch: 2, pkt_anchor: 2 }
    );

    // 4. UAV-3 sends 90-B SWM4 CATCHUP_REQ -> Leader responds with EXACT 950-B (4 x <=250 B chunks!) SWM5!
    let req = swarm[3].create_catchup_request();
    assert_eq!(req.len(), CATCHUP_REQ_LEN);
    let (ok, resp) = swarm[0].respond_catchup_request(&req).unwrap();
    assert!(ok);
    assert_eq!(resp.len(), CATCHUP_RESP_PQ_LEN);

    let chunks = packetize_sw_mls(&resp);
    assert_eq!(chunks.len(), 4);
    for ch in &chunks {
        assert!(ch.len() <= 250);
    }

    // Reassemble 4 chunks -> UAV-3 processes SWM5 -> jumps to Epoch 2 & decrypts buffered pkt_ep2!
    let mut reasm = SwMlsReassembler::new();
    let mut full = None;
    for ch in chunks {
        full = reasm.feed(&ch);
    }
    let full = full.expect("4-chunk reassembly");
    assert_eq!(swarm[3].process_catchup_response(&full).unwrap(), 2);
    assert!(matches!(
        swarm[3].decrypt_group_mavlink(&pkt_ep2),
        GroupDecryptStatus::Ok { epoch: 2, .. }
    ));

    // 5. Evicted UAV-5 sends CATCHUP_REQ -> Leader REJECTS with 16-B SWM6 EVICTED_NACK!
    let req_evicted = swarm[5].create_catchup_request();
    let (ok_ev, nack) = swarm[0].respond_catchup_request(&req_evicted).unwrap();
    assert!(!ok_ev);
    assert_eq!(nack.len(), EVICTED_NACK_LEN);
    assert!(swarm[5].process_catchup_response(&nack).is_err());
}

#[test]
fn test_window_expiry_beyond_w3_evicts_stale_uav() {
    // Lagging UAV stuck at Epoch 0 while group advances to Epoch 4 (lag = 4 > W = 3) -> OUT GROUP!
    let (mut swarm, _, _, _) = create_test_swarm(0x4203, 4, SwMlsMode::Classical, CipherSuite::ChaCha20Poly1305, 3);

    // Advance Leader & UAV-1 through Epochs 1, 2, 3, 4 while UAV-2 sleeps at Epoch 0!
    swarm[0].advance_soft_epoch().unwrap(); // 1
    swarm[0].advance_soft_epoch().unwrap(); // 2
    let c3 = swarm[0].create_commit(None).unwrap(); // Anchor 3
    swarm[1].process_commit(&c3).unwrap();
    swarm[0].advance_soft_epoch().unwrap(); // 4 (now 4 - 0 = 4 > W = 3!)

    // 1. Stale UAV-2 (Epoch 0) tries to send telemetry -> Leader REJECTS as OutOfWindow!
    let stale_pkt = swarm[2].encrypt_group_mavlink(102, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    assert!(matches!(
        swarm[0].decrypt_group_mavlink(&stale_pkt),
        GroupDecryptStatus::OutOfWindow { pkt_epoch: 0, local_epoch: 4 }
    ));

    // 2. Stale UAV-2 tries to receive Epoch 4 telemetry -> OutOfWindow!
    let fresh_pkt = swarm[0].encrypt_group_mavlink(100, 1, &Heartbeat::new_quadrotor_active()).unwrap();
    assert!(matches!(
        swarm[2].decrypt_group_mavlink(&fresh_pkt),
        GroupDecryptStatus::OutOfWindow { pkt_epoch: 4, local_epoch: 0 }
    ));

    // 3. Stale UAV-2 tries to request Catch-Up (lag = 4 > W = 3) -> Leader sends SWM6 OUT GROUP!
    let req = swarm[2].create_catchup_request();
    let (ok, nack) = swarm[0].respond_catchup_request(&req).unwrap();
    assert!(!ok);
    assert_eq!(nack.len(), EVICTED_NACK_LEN);
    assert!(swarm[2].process_catchup_response(&nack).is_err());

    // Verify Classical Catch-Up fits in 1 single 182-B frame for healthy peer UAV-1 (epoch 3 -> 4)
    let req1 = swarm[1].create_catchup_request();
    let (ok1, resp1) = swarm[0].respond_catchup_request(&req1).unwrap();
    assert!(ok1);
    assert_eq!(resp1.len(), CATCHUP_RESP_CL_LEN);
    assert_eq!(packetize_sw_mls(&resp1).len(), 1);
}

#[test]
fn test_swarm_scaling_4_8_16_pq_and_classical() {
    for &n in &[4usize, 8, 16] {
        for &mode in &[SwMlsMode::PqHybrid, SwMlsMode::PqFull, SwMlsMode::Classical] {
            let (mut swarm, _, _, _) =
                create_test_swarm(0x5000 + n as u16, n, mode, CipherSuite::ChaCha20Poly1305, 3);
            let commit = swarm[0].create_commit(None).expect("commit");
            let chunks = packetize_sw_mls(&commit);
            for ch in &chunks {
                assert!(ch.len() <= 250);
            }
            for leaf in 1..n {
                assert_eq!(swarm[leaf].process_commit(&commit).unwrap(), 1);
                assert_eq!(swarm[leaf].tree.tree_hash(), swarm[0].tree.tree_hash());
            }
            // Verify last leaf can also commit & evict leaf 1!
            let evict_commit = swarm[n - 1].create_commit(Some(1)).expect("evict commit");
            for leaf in 0..(n - 1) {
                if leaf == 1 {
                    assert!(swarm[leaf].process_commit(&evict_commit).is_err());
                } else {
                    assert_eq!(swarm[leaf].process_commit(&evict_commit).unwrap(), 2);
                }
            }
        }
    }
}

#[test]
fn test_pq_full_mldsa44_hard_evict_and_chunked_catchup() {
    let (mut swarm, _, _, _) =
        create_test_swarm(0x4209, 8, SwMlsMode::PqFull, CipherSuite::ChaCha20Poly1305, 3);
    let commit = swarm[0].create_commit(Some(5)).expect("PQ-Full HARD_EVICT");
    assert!(commit.len() > 8000); // ML-KEM + X25519 + Ed25519 + ML-DSA-44
    // Tampering a single bit in the trailing ML-DSA-44 signature MUST be rejected!
    let mut bad_commit = commit.clone();
    let last = bad_commit.len() - 1;
    bad_commit[last] ^= 0x01;
    assert!(swarm[1].process_commit(&bad_commit).is_err());
    // Valid commit succeeds on healthy leaf 1, locks out leaf 5
    assert_eq!(swarm[1].process_commit(&commit).unwrap(), 1);
    assert!(swarm[5].process_commit(&commit).is_err());

    // Lagging leaf 3 emits 2,510-B (11-chunk) SWM4, receives 3,370-B (15-chunk) SWM5!
    let req = swarm[3].create_catchup_request();
    assert_eq!(req.len(), CATCHUP_REQ_PQFULL_LEN);
    assert_eq!(packetize_sw_mls(&req).len(), 11);

    let (ok, resp) = swarm[0].respond_catchup_request(&req).unwrap();
    assert!(ok);
    assert_eq!(resp.len(), CATCHUP_RESP_PQFULL_LEN);
    assert_eq!(packetize_sw_mls(&resp).len(), 15);

    // Tampered ML-DSA-44 byte in SWM5 MUST be rejected!
    let mut bad_resp = resp.clone();
    let rlast = bad_resp.len() - 10;
    bad_resp[rlast] ^= 0x80;
    assert!(swarm[3].process_catchup_response(&bad_resp).is_err());

    assert_eq!(swarm[3].process_catchup_response(&resp).unwrap(), 1);
}
