//! Message serialization, deserialization, and boundary condition tests.

use sec_mavlink::messages::standard::{Attitude, CommandLong, GlobalPositionInt, Heartbeat, MavlinkPayload};

#[test]
fn test_heartbeat_roundtrip_and_edge_cases() {
    let hb = Heartbeat {
        custom_mode: 0xFFFFFFFF,
        mav_type: 255,
        autopilot: 255,
        base_mode: 255,
        system_status: 255,
        mavlink_version: 255,
    };

    let serialized = hb.serialize_payload();
    assert_eq!(serialized.len(), 9);

    let deserialized = Heartbeat::deserialize_payload(&serialized).expect("Deserialization failed");
    assert_eq!(hb, deserialized);

    // Truncated buffer should fail gracefully
    assert!(Heartbeat::deserialize_payload(&serialized[0..8]).is_none());
    assert!(Heartbeat::deserialize_payload(&[]).is_none());
}

#[test]
fn test_global_position_int_extremes() {
    let pos = GlobalPositionInt {
        time_boot_ms: u32::MAX,
        lat: -900_000_000,   // -90 deg
        lon: 1800_000_000,   // +180 deg
        alt: -500_000,       // Below sea level (-500m)
        relative_alt: 10_000_000,
        vx: -32768,          // Min i16
        vy: 32767,           // Max i16
        vz: -1000,
        hdg: 35999,          // 359.99 deg
    };

    let bytes = pos.serialize_payload();
    assert_eq!(bytes.len(), 28);

    let parsed = GlobalPositionInt::deserialize_payload(&bytes).expect("GPS parse failed");
    assert_eq!(pos, parsed);

    // Truncated buffer test
    assert!(GlobalPositionInt::deserialize_payload(&bytes[0..27]).is_none());
}

#[test]
fn test_attitude_floating_point_precision() {
    let att = Attitude {
        time_boot_ms: 54321,
        roll: -std::f32::consts::PI,
        pitch: std::f32::consts::FRAC_PI_2,
        yaw: 0.000001,
        rollspeed: -0.05,
        pitchspeed: 0.12,
        yawspeed: -0.999,
    };

    let bytes = att.serialize_payload();
    assert_eq!(bytes.len(), 28);

    let parsed = Attitude::deserialize_payload(&bytes).expect("Attitude parse failed");
    assert_eq!(att.time_boot_ms, parsed.time_boot_ms);
    assert!((att.roll - parsed.roll).abs() < 1e-6);
    assert!((att.pitch - parsed.pitch).abs() < 1e-6);
    assert!((att.yaw - parsed.yaw).abs() < 1e-6);
    assert!((att.rollspeed - parsed.rollspeed).abs() < 1e-6);
}

#[test]
fn test_command_long_roundtrip() {
    let cmd = CommandLong {
        param1: 1.0,
        param2: 2.0,
        param3: 3.0,
        param4: 4.0,
        param5: 5.0,
        param6: 6.0,
        param7: 7.0,
        command: 512, // MAV_CMD_REQUEST_MESSAGE
        target_system: 1,
        target_component: 1,
        confirmation: 2,
    };

    let bytes = cmd.serialize_payload();
    assert_eq!(bytes.len(), 33);

    let parsed = CommandLong::deserialize_payload(&bytes).expect("CommandLong parse failed");
    assert_eq!(cmd, parsed);
    assert!(CommandLong::deserialize_payload(&bytes[0..32]).is_none());
}
