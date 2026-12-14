//! Sliding-window Anti-Replay Protection for Secure-MAVLink
//!
//! Based on RFC 6479 (Strict Anti-Replay Subsystem with 64/128-packet bitmask window).
//! Protects UAV telemetry from packet replay and out-of-order injection attacks.

/// Size of the sliding window in packets (64 packets tracked in a u64 bitmap)
pub const WINDOW_SIZE: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntiReplayFilter {
    /// Highest valid sequence counter received so far
    highest_counter: u64,
    /// Bitmask tracking received packets within `[highest_counter - 63, highest_counter]`
    /// Bit 0 corresponds to `highest_counter`, bit 1 to `highest_counter - 1`, etc.
    bitmap: u64,
    /// Whether at least one packet has been validated
    initialized: bool,
}

impl Default for AntiReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiReplayFilter {
    pub fn new() -> Self {
        Self {
            highest_counter: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    /// Reset filter state (e.g. upon establishing a new session)
    pub fn reset(&mut self) {
        self.highest_counter = 0;
        self.bitmap = 0;
        self.initialized = false;
    }

    pub fn highest_counter(&self) -> u64 {
        self.highest_counter
    }

    /// Read-only precheck. Commit with check_and_update only after authentication.
    pub fn check(&self, counter: u64) -> bool {
        if !self.initialized || counter > self.highest_counter {
            return true;
        }
        let diff = self.highest_counter - counter;
        diff < WINDOW_SIZE && self.bitmap & (1u64 << diff) == 0
    }

    /// Check if a packet counter is valid (not replayed and within acceptable window),
    /// and update the filter state upon acceptance.
    ///
    /// Returns `true` if accepted (valid & fresh), `false` if rejected (replayed or too old).
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.highest_counter = counter;
            self.bitmap = 1; // Mark bit 0 (current highest)
            self.initialized = true;
            return true;
        }

        // Case 1: Packet counter is strictly greater than highest observed counter
        if counter > self.highest_counter {
            let diff = counter - self.highest_counter;
            if diff < WINDOW_SIZE {
                // Shift bitmap left by diff
                self.bitmap = (self.bitmap << diff) | 1;
            } else {
                // Large jump forward: invalidate entire prior window
                self.bitmap = 1;
            }
            self.highest_counter = counter;
            true
        } else {
            // Case 2: Packet counter is <= highest_counter (out-of-order or replay)
            let diff = self.highest_counter - counter;

            // If packet is older than window size, reject as too stale
            if diff >= WINDOW_SIZE {
                return false;
            }

            let mask = 1u64 << diff;
            // If bit is already set, this packet was already processed -> REPLAY ATTACK!
            if (self.bitmap & mask) != 0 {
                return false;
            }

            // Packet is valid and out-of-order within window -> accept and set bit
            self.bitmap |= mask;
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sequential_packets() {
        let mut filter = AntiReplayFilter::new();
        for i in 1..=100 {
            assert!(
                filter.check_and_update(i),
                "Packet {} should be accepted",
                i
            );
        }
        assert_eq!(filter.highest_counter(), 100);
    }

    #[test]
    fn test_replay_rejection() {
        let mut filter = AntiReplayFilter::new();
        assert!(filter.check_and_update(10));
        assert!(filter.check_and_update(11));

        // Replaying packet 10 must fail
        assert!(
            !filter.check_and_update(10),
            "Replayed packet 10 must be rejected"
        );
        // Replaying packet 11 must fail
        assert!(
            !filter.check_and_update(11),
            "Replayed packet 11 must be rejected"
        );
    }

    #[test]
    fn test_out_of_order_within_window() {
        let mut filter = AntiReplayFilter::new();
        assert!(filter.check_and_update(10));
        assert!(filter.check_and_update(15)); // Jump forward by 5

        // Packets 11, 12, 13, 14 arrive out of order
        assert!(filter.check_and_update(12));
        assert!(filter.check_and_update(14));
        assert!(filter.check_and_update(11));
        assert!(filter.check_and_update(13));

        // Duplicate out of order packets must be rejected
        assert!(!filter.check_and_update(12));
        assert!(!filter.check_and_update(14));
    }

    #[test]
    fn test_stale_packet_outside_window() {
        let mut filter = AntiReplayFilter::new();
        assert!(filter.check_and_update(100));

        // Window covers [100 - 63 = 37 .. 100]
        assert!(
            filter.check_and_update(37),
            "Boundary packet 37 should be accepted"
        );
        assert!(
            !filter.check_and_update(36),
            "Stale packet 36 outside window must be rejected"
        );
        assert!(!filter.check_and_update(1), "Old packet 1 must be rejected");
    }
}
