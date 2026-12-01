//! CRC-16/ARC as used by SIA DC-09 (polynomial 0xA001 reflected, init 0).

/// Compute the DC-09 CRC over `data` (everything between the length field
/// and the trailing CR, i.e. starting at the opening quote of the ID token).
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0xA001;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_standard_check_value() {
        assert_eq!(crc16(b"123456789"), 0xBB3D);
    }
}
