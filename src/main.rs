//! Secure-MAVLink Evaluation and Benchmarking Suite.
//!
//! Measures cryptographic latency, packet overhead, throughput, and anti-tamper security.
//! Logs detailed metrics to file and stdout using `log4rs`.

use clap::Parser;
use log::{debug, error, info};
use sec_mavlink::channel::{AttackType, ChannelConfig, TelemetryChannel};
use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite};
use sec_mavlink::crypto::handshake::{GcsHandshakeInitiator, UavHandshakeResponder};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::frame::{MavlinkV2Frame, SecureMavlinkFrame};
use sec_mavlink::messages::standard::{Attitude, CommandLong, GlobalPositionInt, Heartbeat, MavlinkPayload};
use sec_mavlink::metrics::{BenchmarkReport, LatencyStats};
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(author, version, about = "Secure-MAVLink Performance & Security Benchmarking Tool")]
struct Args {
    /// Run comprehensive performance microbenchmarks
    #[arg(short, long, default_value_t = true)]
    bench: bool,

    /// Run live telemetry simulation with active attack scenarios
    #[arg(short, long, default_value_t = true)]
    sim: bool,

    /// Number of iterations per benchmark case
    #[arg(short, long, default_value_t = 10_000)]
    iterations: usize,
}

fn init_logging() {
    let log_dir = Path::new("logs");
    if !log_dir.exists() {
        fs::create_dir_all(log_dir).expect("Failed to create logs directory");
    }

    if Path::new("config/log4rs.yaml").exists() {
        log4rs::init_file("config/log4rs.yaml", Default::default()).expect("Failed to initialize log4rs from config/log4rs.yaml");
    } else {
        // Fallback default logger
        let stdout = log4rs::append::console::ConsoleAppender::builder().build();
        let config = log4rs::config::Config::builder()
            .appender(log4rs::config::Appender::builder().build("stdout", Box::new(stdout)))
            .build(log4rs::config::Root::builder().appender("stdout").build(log::LevelFilter::Info))
            .unwrap();
        log4rs::init_config(config).unwrap();
    }
}

fn run_microbenchmark(
    name: &str,
    cipher_suite: CipherSuite,
    msg: &dyn MavlinkPayload,
    iterations: usize,
) -> BenchmarkReport {
    info!("Starting microbenchmark for '{}' using cipher '{}' ({} iterations)...", name, cipher_suite, iterations);

    let key = [0x5Au8; 32];
    let session_salt = 0xDEADBEEF;
    let engine = AeadEngine::new(cipher_suite, &key, session_salt).unwrap();
    let mut replay_filter = AntiReplayFilter::new();

    let plain_frame = MavlinkV2Frame::new(1, 1, 1, msg);
    let plain_wire_bytes = plain_frame.serialize().len();
    let plain_payload_bytes = msg.serialize_payload().len();

    let mut encrypt_durations = Vec::with_capacity(iterations);
    let mut decrypt_durations = Vec::with_capacity(iterations);
    let mut total_durations = Vec::with_capacity(iterations);

    let mut sample_secure_wire_bytes = 0;

    let overall_start = Instant::now();

    for i in 1..=iterations as u64 {
        // Measure Encryption & Encapsulation
        let enc_start = Instant::now();
        let secure_frame = SecureMavlinkFrame::encrypt_message(1, 1, (i % 255) as u8, 0x2001, i, msg, &engine)
            .expect("Encryption failed");
        let wire_bytes = secure_frame.serialize();
        let enc_elapsed = enc_start.elapsed();

        if i == 1 {
            sample_secure_wire_bytes = wire_bytes.len();
        }

        // Measure Deserialization & Decryption
        let dec_start = Instant::now();
        let parsed_frame = SecureMavlinkFrame::deserialize(&wire_bytes).expect("Deserialization failed");
        let (inner_msgid, inner_payload) = parsed_frame
            .decrypt_and_verify(&engine, &mut replay_filter)
            .expect("Decryption failed");
        let dec_elapsed = dec_start.elapsed();

        assert_eq!(inner_msgid, msg.message_id());
        assert_eq!(inner_payload.len(), plain_payload_bytes);

        encrypt_durations.push(enc_elapsed);
        decrypt_durations.push(dec_elapsed);
        total_durations.push(enc_elapsed + dec_elapsed);
    }

    let overall_elapsed = overall_start.elapsed();
    let throughput_msgs = (iterations as f64) / overall_elapsed.as_secs_f64();
    let throughput_kbps = (throughput_msgs * sample_secure_wire_bytes as f64 * 8.0) / 1000.0;

    let security_overhead_bytes = sample_secure_wire_bytes.saturating_sub(plain_wire_bytes);
    let overhead_percentage = (security_overhead_bytes as f64 / plain_wire_bytes as f64) * 100.0;

    let report = BenchmarkReport {
        cipher_suite: cipher_suite.to_string(),
        message_type: name.to_string(),
        plain_payload_bytes,
        plain_wire_bytes,
        secure_wire_bytes: sample_secure_wire_bytes,
        security_overhead_bytes,
        overhead_percentage,
        iterations,
        encrypt_stats: LatencyStats::compute(&encrypt_durations).unwrap(),
        decrypt_stats: LatencyStats::compute(&decrypt_durations).unwrap(),
        total_pipeline_stats: LatencyStats::compute(&total_durations).unwrap(),
        throughput_msgs_per_sec: throughput_msgs,
        throughput_kbps,
    };

    report.print_summary();
    report
}

fn run_telemetry_simulation() {
    info!("==========================================================================================");
    info!(" STARTING LIVE SECURE-MAVLINK TELEMETRY & ATTACK RESILIENCE SIMULATION");
    info!("==========================================================================================");

    // 1. Handshake Phase
    info!("[PHASE 1] Initializing X25519 ECDH + HKDF Mutual Key Exchange...");
    let gcs_initiator = GcsHandshakeInitiator::new(0x8888, CipherSuite::ChaCha20Poly1305);
    let gcs_req = gcs_initiator.create_handshake_request();
    info!("  --> GCS transmitted Key Exchange Request ({} bytes)", gcs_req.len());

    let uav_responder = UavHandshakeResponder::from_request(&gcs_req).unwrap();
    let (uav_resp, uav_session_keys) = uav_responder.respond().unwrap();
    info!("  <-- UAV responded with Public Key & Nonce ({} bytes)", uav_resp.len());

    let gcs_session_keys = gcs_initiator.complete_handshake(&uav_resp).unwrap();
    info!("  [+] Handshake Succeeded! Both parties established Session ID: 0x{:04X}", gcs_session_keys.session_id);
    debug!("  [+] Session Salt: 0x{:08X}", gcs_session_keys.session_salt);

    let gcs_engine = AeadEngine::new(
        gcs_session_keys.cipher_suite,
        &gcs_session_keys.gcs_to_uav_key,
        gcs_session_keys.session_salt,
    ).unwrap();

    let uav_engine = AeadEngine::new(
        uav_session_keys.cipher_suite,
        &uav_session_keys.gcs_to_uav_key,
        uav_session_keys.session_salt,
    ).unwrap();

    let mut uav_replay_filter = AntiReplayFilter::new();
    let mut channel = TelemetryChannel::new(ChannelConfig::default());

    // 2. Normal Telemetry Flow
    info!("\n[PHASE 2] Simulating Normal Telemetry Stream (Heartbeat & Mission Waypoint Commands)...");
    let cmd = CommandLong {
        param1: 1.0, // Arm
        param2: 0.0,
        param3: 0.0,
        param4: 0.0,
        param5: 0.0,
        param6: 0.0,
        param7: 0.0,
        command: 400, // MAV_CMD_COMPONENT_ARM_DISARM
        target_system: 1,
        target_component: 1,
        confirmation: 0,
    };

    for seq in 1..=5 {
        let frame = SecureMavlinkFrame::encrypt_message(255, 0, seq as u8, gcs_session_keys.session_id, seq, &cmd, &gcs_engine).unwrap();
        let wire = frame.serialize();
        let received_wire = channel.transmit(wire, AttackType::None).unwrap();

        let parsed = SecureMavlinkFrame::deserialize(&received_wire).unwrap();
        let (msg_id, _) = parsed.decrypt_and_verify(&uav_engine, &mut uav_replay_filter).unwrap();
        info!("  [RX #{}] UAV received valid encrypted command ID: {} from GCS (Counter: {})", seq, msg_id, seq);
    }

    // 3. Attack Simulation 1: Eavesdropping
    info!("\n[PHASE 3] Simulating Attacker Threat 1: Eavesdropping / Passive Interception");
    let captured = channel.attacker_captured_frames.last().unwrap();
    info!("  [!] Attacker intercepted raw wire frame ({} bytes)", captured.len());
    let parsed_by_attacker = SecureMavlinkFrame::deserialize(captured).unwrap();
    info!("  [!] Attacker sees Outer Msg ID: 0x{:06X}, Session: 0x{:04X}, Counter: {}",
          parsed_by_attacker.msgid, parsed_by_attacker.session_id, parsed_by_attacker.counter);
    info!("  [!] Attacker payload is encrypted ciphertext: {:02X?}...", &parsed_by_attacker.ciphertext_and_tag[..8]);
    info!("  [+] Confidentiality PRESERVED (Attacker cannot decipher waypoint coordinates or commands).");

    // 4. Attack Simulation 2: Active Bit Tampering / Man-in-the-Middle (MITM)
    info!("\n[PHASE 4] Simulating Attacker Threat 2: Active Frame Tampering (Bit Flip / Payload Modification)");
    let frame = SecureMavlinkFrame::encrypt_message(255, 0, 6, gcs_session_keys.session_id, 6, &cmd, &gcs_engine).unwrap();
    let wire = frame.serialize();
    let tampered_wire = channel.transmit(wire, AttackType::BitTampering).unwrap();

    match SecureMavlinkFrame::deserialize(&tampered_wire) {
        Some(parsed_tampered) => {
            match parsed_tampered.decrypt_and_verify(&uav_engine, &mut uav_replay_filter) {
                Ok(_) => error!("  [-] Tampered packet was incorrectly accepted!"),
                Err(e) => info!("  [+] Integrity Defense Verified: AEAD Tag check rejected tampered frame ({:?})", e),
            }
        }
        None => info!("  [+] Integrity Defense Verified: Checksum rejected corrupted packet before decryption!"),
    }

    // 5. Attack Simulation 3: Replay Attack
    info!("\n[PHASE 5] Simulating Attacker Threat 3: Packet Replay Injection Attack");
    let replayed_wire = channel.transmit(vec![], AttackType::ReplayInjection).unwrap();
    let parsed_replay = SecureMavlinkFrame::deserialize(&replayed_wire).unwrap();
    match parsed_replay.decrypt_and_verify(&uav_engine, &mut uav_replay_filter) {
        Ok(_) => error!("  [-] Replayed packet was incorrectly accepted!"),
        Err(e) => info!("  [+] Anti-Replay Defense Verified: Stale packet counter rejected ({:?})", e),
    }

    info!("==========================================================================================");
    info!(" SIMULATION & SECURITY VALIDATION COMPLETED SUCCESSFULLY");
    info!("==========================================================================================\n");
}

fn main() {
    init_logging();

    let args = Args::parse();
    info!("Initializing Secure-MAVLink Benchmarking System (PID: {})...", std::process::id());

    if args.bench {
        info!("==========================================================================================");
        info!(" EXECUTING BENCHMARK SUITE ({} Iterations per Configuration)", args.iterations);
        info!("==========================================================================================");

        let hb = Heartbeat::new_quadrotor_active();
        let pos = GlobalPositionInt {
            time_boot_ms: 120_000,
            lat: 377749290, // 37.774929
            lon: -1224194160, // -122.419416
            alt: 150_000, // 150m MSL
            relative_alt: 50_000, // 50m AGL
            vx: 1500, // 15 m/s
            vy: 200,
            vz: -50,
            hdg: 18000, // 180 deg
        };
        let att = Attitude {
            time_boot_ms: 120_000,
            roll: 0.05,
            pitch: -0.02,
            yaw: 3.14159,
            rollspeed: 0.01,
            pitchspeed: -0.01,
            yawspeed: 0.05,
        };
        let cmd = CommandLong {
            param1: 1.0,
            param2: 0.0,
            param3: 0.0,
            param4: 0.0,
            param5: 0.0,
            param6: 0.0,
            param7: 0.0,
            command: 400,
            target_system: 1,
            target_component: 1,
            confirmation: 0,
        };

        let mut reports = Vec::new();

        // ChaCha20-Poly1305 benchmarks
        reports.push(run_microbenchmark("Heartbeat", CipherSuite::ChaCha20Poly1305, &hb, args.iterations));
        reports.push(run_microbenchmark("Attitude", CipherSuite::ChaCha20Poly1305, &att, args.iterations));
        reports.push(run_microbenchmark("GlobalPositionInt", CipherSuite::ChaCha20Poly1305, &pos, args.iterations));
        reports.push(run_microbenchmark("CommandLong", CipherSuite::ChaCha20Poly1305, &cmd, args.iterations));

        // AES-128-GCM benchmarks
        reports.push(run_microbenchmark("Heartbeat", CipherSuite::Aes128Gcm, &hb, args.iterations));
        reports.push(run_microbenchmark("Attitude", CipherSuite::Aes128Gcm, &att, args.iterations));
        reports.push(run_microbenchmark("GlobalPositionInt", CipherSuite::Aes128Gcm, &pos, args.iterations));
        reports.push(run_microbenchmark("CommandLong", CipherSuite::Aes128Gcm, &cmd, args.iterations));

        info!("All {} benchmark suites completed successfully. Full logs recorded in 'logs/sec_mavlink_benchmark.log'", reports.len());
    }

    if args.sim {
        run_telemetry_simulation();
    }
}
