//! Timing and integrity helpers for late, live AT86RF233 frame-buffer reads.

const BYTE_AIR_US: u64 = 32; // 2.4 GHz O-QPSK, 250 kb/s
const MIN_PSDU: u8 = 48;
const MAX_PSDU: u8 = 127;
// Datasheet tTR10 is nominally 16 us from SLP_TR to TX; this is a
// provisional estimate, not a measured on-air turnaround guarantee.
const ACK_STROBE_OFFSET_US: u64 = 192 - 16;

pub fn ack_strobe_delay(phy_end_us: u64, now_us: u64) -> Option<u16> {
    let delay = (phy_end_us + ACK_STROBE_OFFSET_US).saturating_sub(now_us);
    if delay < 2 {
        None
    } else {
        u16::try_from(delay).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overlap {
    pub len: u8,
    pub rx_start_us: u64, // RX_START indicates reception of the PHR
    pub begin_us: u64,
    pub expected_end_us: u64,
}

impl Overlap {
    pub fn new(len: u8, rx_start_us: u64) -> Option<Self> {
        if !(MIN_PSDU..=MAX_PSDU).contains(&len) {
            return None;
        }
        let expected_end_us = rx_start_us + u64::from(len) * BYTE_AIR_US;
        // About one SPI burst before PHY end, less a guard for IRQ/air timestamp
        // uncertainty. The command+PHR+PSDU take 4/3 us per byte at 6 MHz.
        let lead = ((u64::from(len) + 2) * 4 / 3).saturating_sub(24);
        Some(Self {
            len,
            rx_start_us,
            begin_us: expected_end_us - lead,
            expected_end_us,
        })
    }

    pub fn prefix_len(self, now_us: u64) -> usize {
        // Only bulk-read bytes conservatively known to have arrived. Always
        // read the final octet through the hardware empty indication.
        let air_octets = (now_us.saturating_sub(self.rx_start_us) / BYTE_AIR_US).saturating_sub(2);
        air_octets.min(u64::from(self.len - 1)) as usize
    }

    pub fn useful_now(self, now_us: u64) -> bool {
        now_us >= self.begin_us && self.expected_end_us.saturating_sub(now_us) >= 24
    }
}

const fn crc_table() -> [u16; 16] {
    let mut table = [0; 16];
    let mut i = 0;
    while i < 16 {
        let mut r = i as u16;
        let mut b = 0;
        while b < 4 {
            r = (r >> 1) ^ if r & 1 != 0 { 0x8408 } else { 0 };
            b += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
}

const FCS: [u16; 16] = crc_table();

#[inline(always)]
pub fn fcs_octet(mut crc: u16, octet: u8) -> u16 {
    crc = (crc >> 4) ^ FCS[(usize::from(crc as u8 ^ octet)) & 15];
    (crc >> 4) ^ FCS[(usize::from(crc as u8 ^ (octet >> 4))) & 15]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_frame_can_shift_over_140_us_and_leaves_validated_tail() {
        let rx = Overlap::new(127, 65_000).unwrap();
        assert_eq!(rx.expected_end_us - rx.begin_us, 148);
        assert!(rx.begin_us > 65_535); // the compare target crosses an epoch
        assert!(rx.useful_now(rx.begin_us));
        assert!(!rx.useful_now(rx.expected_end_us - 10));
        assert_eq!(rx.prefix_len(rx.begin_us), 120);
        assert_eq!(rx.prefix_len(rx.expected_end_us + 200), 126);
    }

    #[test]
    fn short_or_invalid_frames_keep_the_normal_irq_path() {
        for len in [0, 3, 5, 47, 128, 255] {
            assert!(Overlap::new(len, 0).is_none());
        }
        assert!(Overlap::new(48, 0).is_some());
    }

    #[test]
    fn ack_preparation_does_not_trigger_transmit_immediately() {
        assert_eq!(ack_strobe_delay(10_000, 10_045), Some(131));
        assert_eq!(ack_strobe_delay(10_000, 10_174), Some(2));
        assert_eq!(ack_strobe_delay(10_000, 10_176), None);
        assert_eq!(ack_strobe_delay(10_000, 10_205), None);
    }

    #[test]
    fn ieee802154_fcs_checks_the_complete_psdu_including_wire_fcs() {
        let expected = b"123456789".iter().copied().fold(0, fcs_octet);
        assert_eq!(expected, 0x2189); // CRC-16/KERMIT check vector
        assert_eq!(
            expected.to_le_bytes().into_iter().fold(expected, fcs_octet),
            0
        );
        assert_ne!([0x88, 0x21].into_iter().fold(expected, fcs_octet), 0);
    }
}
