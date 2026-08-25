//! MAVLink CRC-16 (ITU-T X.25 / MCRF4XX) implementation
//!
//! Polynomial: x^16 + x^12 + x^5 + 1 (0x1021)
//! Initial value: 0xFFFF

/// Initial CRC accumulator value for MAVLink
pub const CRC_INIT_VALUE: u16 = 0xFFFF;

/// Accumulate a single byte into the running CRC accumulator.
#[inline]
pub fn crc_accumulate(byte: u8, mut crc: u16) -> u16 {
    let mut tmp = byte ^ (crc & 0xFF) as u8;
    tmp ^= tmp << 4;
    crc = (crc >> 8) ^ ((tmp as u16) << 8) ^ ((tmp as u16) << 3) ^ ((tmp as u16) >> 4);
    crc
}

/// Accumulate a buffer of bytes into the running CRC accumulator.
#[inline]
pub fn crc_accumulate_buffer(buffer: &[u8], mut crc: u16) -> u16 {
    for &byte in buffer {
        crc = crc_accumulate(byte, crc);
    }
    crc
}

/// Calculate the 16-bit CRC for a given buffer.
#[inline]
pub fn crc_calculate(buffer: &[u8]) -> u16 {
    crc_accumulate_buffer(buffer, CRC_INIT_VALUE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc_calculation() {
        let data = b"Hello MAVLink";
        let crc1 = crc_calculate(data);
        assert_ne!(crc1, 0);

        // Incremental accumulation matches full buffer calculation
        let mut crc2 = CRC_INIT_VALUE;
        crc2 = crc_accumulate_buffer(&data[0..5], crc2);
        crc2 = crc_accumulate_buffer(&data[5..], crc2);
        assert_eq!(crc1, crc2);
    }
}
