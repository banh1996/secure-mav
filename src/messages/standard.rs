//! Standard MAVLink Messages for UAV telemetry simulation.

use byteorder::{ByteOrder, LittleEndian};
use serde::{Deserialize, Serialize};

pub trait MavlinkPayload: Send + Sync {
    fn message_id(&self) -> u32;
    fn serialize_payload(&self) -> Vec<u8>;
    fn deserialize_payload(buf: &[u8]) -> Option<Self>
    where
        Self: Sized;
}

/// MAVLink Heartbeat Message (Msg ID: 0, 9 bytes payload)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub custom_mode: u32,
    pub mav_type: u8,
    pub autopilot: u8,
    pub base_mode: u8,
    pub system_status: u8,
    pub mavlink_version: u8,
}

impl Heartbeat {
    pub const MSG_ID: u32 = 0;

    pub fn new_quadrotor_active() -> Self {
        Self {
            custom_mode: 0,
            mav_type: 2, // MAV_TYPE_QUADROTOR
            autopilot: 3, // MAV_AUTOPILOT_ARDUPILOTMEGA or PX4
            base_mode: 128 | 64 | 16 | 4, // MAV_MODE_FLAG_SAFETY_ARMED | MANUAL | STABILIZE
            system_status: 4, // MAV_STATE_ACTIVE
            mavlink_version: 3, // MAVLink v2
        }
    }
}

impl MavlinkPayload for Heartbeat {
    fn message_id(&self) -> u32 {
        Self::MSG_ID
    }

    fn serialize_payload(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 9];
        LittleEndian::write_u32(&mut buf[0..4], self.custom_mode);
        buf[4] = self.mav_type;
        buf[5] = self.autopilot;
        buf[6] = self.base_mode;
        buf[7] = self.system_status;
        buf[8] = self.mavlink_version;
        buf
    }

    fn deserialize_payload(buf: &[u8]) -> Option<Self> {
        if buf.len() < 9 {
            return None;
        }
        Some(Self {
            custom_mode: LittleEndian::read_u32(&buf[0..4]),
            mav_type: buf[4],
            autopilot: buf[5],
            base_mode: buf[6],
            system_status: buf[7],
            mavlink_version: buf[8],
        })
    }
}

/// MAVLink GlobalPositionInt Message (Msg ID: 33, 28 bytes payload)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GlobalPositionInt {
    pub time_boot_ms: u32,
    pub lat: i32, // Latitude in degrees * 1E7
    pub lon: i32, // Longitude in degrees * 1E7
    pub alt: i32, // Altitude in mm (MSL)
    pub relative_alt: i32, // Altitude above ground in mm
    pub vx: i16, // Ground X speed in cm/s
    pub vy: i16, // Ground Y speed in cm/s
    pub vz: i16, // Ground Z speed in cm/s
    pub hdg: u16, // Heading in cdeg (0..35999)
}

impl GlobalPositionInt {
    pub const MSG_ID: u32 = 33;
}

impl MavlinkPayload for GlobalPositionInt {
    fn message_id(&self) -> u32 {
        Self::MSG_ID
    }

    fn serialize_payload(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 28];
        LittleEndian::write_u32(&mut buf[0..4], self.time_boot_ms);
        LittleEndian::write_i32(&mut buf[4..8], self.lat);
        LittleEndian::write_i32(&mut buf[8..12], self.lon);
        LittleEndian::write_i32(&mut buf[12..16], self.alt);
        LittleEndian::write_i32(&mut buf[16..20], self.relative_alt);
        LittleEndian::write_i16(&mut buf[20..22], self.vx);
        LittleEndian::write_i16(&mut buf[22..24], self.vy);
        LittleEndian::write_i16(&mut buf[24..26], self.vz);
        LittleEndian::write_u16(&mut buf[26..28], self.hdg);
        buf
    }

    fn deserialize_payload(buf: &[u8]) -> Option<Self> {
        if buf.len() < 28 {
            return None;
        }
        Some(Self {
            time_boot_ms: LittleEndian::read_u32(&buf[0..4]),
            lat: LittleEndian::read_i32(&buf[4..8]),
            lon: LittleEndian::read_i32(&buf[8..12]),
            alt: LittleEndian::read_i32(&buf[12..16]),
            relative_alt: LittleEndian::read_i32(&buf[16..20]),
            vx: LittleEndian::read_i16(&buf[20..22]),
            vy: LittleEndian::read_i16(&buf[22..24]),
            vz: LittleEndian::read_i16(&buf[24..26]),
            hdg: LittleEndian::read_u16(&buf[26..28]),
        })
    }
}

/// MAVLink Attitude Message (Msg ID: 30, 28 bytes payload)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attitude {
    pub time_boot_ms: u32,
    pub roll: f32,
    pub pitch: f32,
    pub yaw: f32,
    pub rollspeed: f32,
    pub pitchspeed: f32,
    pub yawspeed: f32,
}

impl Attitude {
    pub const MSG_ID: u32 = 30;
}

impl MavlinkPayload for Attitude {
    fn message_id(&self) -> u32 {
        Self::MSG_ID
    }

    fn serialize_payload(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 28];
        LittleEndian::write_u32(&mut buf[0..4], self.time_boot_ms);
        LittleEndian::write_f32(&mut buf[4..8], self.roll);
        LittleEndian::write_f32(&mut buf[8..12], self.pitch);
        LittleEndian::write_f32(&mut buf[12..16], self.yaw);
        LittleEndian::write_f32(&mut buf[16..20], self.rollspeed);
        LittleEndian::write_f32(&mut buf[20..24], self.pitchspeed);
        LittleEndian::write_f32(&mut buf[24..28], self.yawspeed);
        buf
    }

    fn deserialize_payload(buf: &[u8]) -> Option<Self> {
        if buf.len() < 28 {
            return None;
        }
        Some(Self {
            time_boot_ms: LittleEndian::read_u32(&buf[0..4]),
            roll: LittleEndian::read_f32(&buf[4..8]),
            pitch: LittleEndian::read_f32(&buf[8..12]),
            yaw: LittleEndian::read_f32(&buf[12..16]),
            rollspeed: LittleEndian::read_f32(&buf[16..20]),
            pitchspeed: LittleEndian::read_f32(&buf[20..24]),
            yawspeed: LittleEndian::read_f32(&buf[24..28]),
        })
    }
}

/// MAVLink CommandLong Message (Msg ID: 76, 33 bytes payload)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandLong {
    pub param1: f32,
    pub param2: f32,
    pub param3: f32,
    pub param4: f32,
    pub param5: f32,
    pub param6: f32,
    pub param7: f32,
    pub command: u16,
    pub target_system: u8,
    pub target_component: u8,
    pub confirmation: u8,
}

impl CommandLong {
    pub const MSG_ID: u32 = 76;
}

impl MavlinkPayload for CommandLong {
    fn message_id(&self) -> u32 {
        Self::MSG_ID
    }

    fn serialize_payload(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 33];
        LittleEndian::write_f32(&mut buf[0..4], self.param1);
        LittleEndian::write_f32(&mut buf[4..8], self.param2);
        LittleEndian::write_f32(&mut buf[8..12], self.param3);
        LittleEndian::write_f32(&mut buf[12..16], self.param4);
        LittleEndian::write_f32(&mut buf[16..20], self.param5);
        LittleEndian::write_f32(&mut buf[20..24], self.param6);
        LittleEndian::write_f32(&mut buf[24..28], self.param7);
        LittleEndian::write_u16(&mut buf[28..30], self.command);
        buf[30] = self.target_system;
        buf[31] = self.target_component;
        buf[32] = self.confirmation;
        buf
    }

    fn deserialize_payload(buf: &[u8]) -> Option<Self> {
        if buf.len() < 33 {
            return None;
        }
        Some(Self {
            param1: LittleEndian::read_f32(&buf[0..4]),
            param2: LittleEndian::read_f32(&buf[4..8]),
            param3: LittleEndian::read_f32(&buf[8..12]),
            param4: LittleEndian::read_f32(&buf[12..16]),
            param5: LittleEndian::read_f32(&buf[16..20]),
            param6: LittleEndian::read_f32(&buf[20..24]),
            param7: LittleEndian::read_f32(&buf[24..28]),
            command: LittleEndian::read_u16(&buf[28..30]),
            target_system: buf[30],
            target_component: buf[31],
            confirmation: buf[32],
        })
    }
}
