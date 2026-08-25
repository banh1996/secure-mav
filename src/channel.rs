//! Simulated Wireless Telemetry Channel with Attack Scenarios for UAV Communication.

use rand::Rng;

/// Represents an active threat simulation on the channel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackType {
    None,
    EavesdropOnly,
    BitTampering,
    HeaderSpoofing,
    ReplayInjection,
}

/// Simulated Channel Configuration
pub struct ChannelConfig {
    pub packet_loss_rate: f64, // e.g. 0.05 for 5% drop rate
    pub max_jitter_ms: u64,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            packet_loss_rate: 0.0,
            max_jitter_ms: 0,
        }
    }
}

/// Telemetry Channel Simulator
pub struct TelemetryChannel {
    pub config: ChannelConfig,
    pub transmitted_packets: usize,
    pub dropped_packets: usize,
    pub attacker_captured_frames: Vec<Vec<u8>>,
}

impl TelemetryChannel {
    pub fn new(config: ChannelConfig) -> Self {
        Self {
            config,
            transmitted_packets: 0,
            dropped_packets: 0,
            attacker_captured_frames: Vec::new(),
        }
    }

    /// Transmit raw frame bytes over channel, with optional simulated attack
    pub fn transmit(&mut self, mut wire_bytes: Vec<u8>, attack: AttackType) -> Option<Vec<u8>> {
        self.transmitted_packets += 1;

        // 1. Simulate packet loss
        if self.config.packet_loss_rate > 0.0 {
            let mut rng = rand::thread_rng();
            if rng.gen_bool(self.config.packet_loss_rate) {
                self.dropped_packets += 1;
                return None;
            }
        }

        // 2. Attacker interception
        self.attacker_captured_frames.push(wire_bytes.clone());

        // 3. Apply Attack Mutation if requested
        match attack {
            AttackType::None | AttackType::EavesdropOnly => Some(wire_bytes),
            AttackType::BitTampering => {
                // Attacker flips bits in the payload/ciphertext
                if wire_bytes.len() > 15 {
                    wire_bytes[14] ^= 0xA5;
                }
                Some(wire_bytes)
            }
            AttackType::HeaderSpoofing => {
                // Attacker alters system ID or sequence number
                if wire_bytes.len() > 6 {
                    wire_bytes[5] = 254; // change sysid
                }
                Some(wire_bytes)
            }
            AttackType::ReplayInjection => {
                // Returns the first captured historical frame rather than the latest
                if let Some(first) = self.attacker_captured_frames.first() {
                    Some(first.clone())
                } else {
                    Some(wire_bytes)
                }
            }
        }
    }
}
