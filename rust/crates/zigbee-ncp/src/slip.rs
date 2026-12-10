//! deCONZ Serial Protocol SLIP (RFC 1055) + 16-bit two's-complement checksum codec.

pub const SLIP_END: u8 = 0xC0;
pub const SLIP_ESC: u8 = 0xDB;
pub const SLIP_ESC_END: u8 = 0xDC;
pub const SLIP_ESC_ESC: u8 = 0xDD;

pub const MAX_DECONZ_FRAME: usize = 256;
pub const MAX_SLIP_FRAME: usize = MAX_DECONZ_FRAME * 2 + 8;

/// deCONZ checksum: two's complement of the 16-bit sum of payload bytes.
pub fn deconz_checksum(payload: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for &b in payload {
        sum = sum.wrapping_add(b as u16);
    }
    sum.wrapping_neg()
}

/// Verify payload + trailing 2-byte LE checksum.
pub fn verify_deconz_frame(frame_with_crc: &[u8]) -> bool {
    if frame_with_crc.len() < 7 {
        return false;
    }
    let split = frame_with_crc.len() - 2;
    let expected = deconz_checksum(&frame_with_crc[..split]);
    let actual = u16::from_le_bytes([frame_with_crc[split], frame_with_crc[split + 1]]);
    expected == actual
}

/// Encode `payload` into SLIP frame with trailing 2-byte LE deCONZ checksum.
pub fn encode_slip(payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    let push_raw = |b: u8, buf: &mut [u8], p: &mut usize| -> Option<()> {
        if *p >= buf.len() {
            return None;
        }
        buf[*p] = b;
        *p += 1;
        Some(())
    };
    let push_esc = |b: u8, buf: &mut [u8], p: &mut usize| -> Option<()> {
        match b {
            SLIP_END => {
                push_raw(SLIP_ESC, buf, p)?;
                push_raw(SLIP_ESC_END, buf, p)
            }
            SLIP_ESC => {
                push_raw(SLIP_ESC, buf, p)?;
                push_raw(SLIP_ESC_ESC, buf, p)
            }
            _ => push_raw(b, buf, p),
        }
    };

    push_raw(SLIP_END, out, &mut pos)?;
    for &b in payload {
        push_esc(b, out, &mut pos)?;
    }
    let crc = deconz_checksum(payload).to_le_bytes();
    push_esc(crc[0], out, &mut pos)?;
    push_esc(crc[1], out, &mut pos)?;
    push_raw(SLIP_END, out, &mut pos)?;
    Some(pos)
}

/// Stateful zero-allocation SLIP decoder for CDC 0.
pub struct SlipDecoder {
    buf: [u8; MAX_DECONZ_FRAME],
    len: usize,
    last_len: usize,
    escaped: bool,
    overflowed: bool,
    pub bad_crc_count: u32,
}

impl Default for SlipDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SlipDecoder {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_DECONZ_FRAME],
            len: 0,
            last_len: 0,
            escaped: false,
            overflowed: false,
            bad_crc_count: 0,
        }
    }

    pub fn last_valid_frame(&self) -> Option<&[u8]> {
        if self.last_len > 0 {
            Some(&self.buf[..self.last_len])
        } else {
            None
        }
    }

    fn reset(&mut self) {
        self.len = 0;
        self.escaped = false;
        self.overflowed = false;
    }

    /// Feed one byte from CDC 0; returns `Some(payload_without_crc)` on valid frame end.
    pub fn feed(&mut self, byte: u8) -> Option<&[u8]> {
        if byte == SLIP_END {
            let valid_len = if !self.overflowed && verify_deconz_frame(&self.buf[..self.len]) {
                Some(self.len - 2)
            } else {
                if self.len > 0 && !self.overflowed {
                    self.bad_crc_count = self.bad_crc_count.wrapping_add(1);
                }
                None
            };
            self.last_len = valid_len.unwrap_or(0);
            self.reset();
            return valid_len.map(|n| &self.buf[..n]);
        }

        if self.overflowed {
            return None;
        }

        let b = if self.escaped {
            self.escaped = false;
            match byte {
                SLIP_ESC_END => SLIP_END,
                SLIP_ESC_ESC => SLIP_ESC,
                _ => {
                    self.overflowed = true;
                    return None;
                }
            }
        } else if byte == SLIP_ESC {
            self.escaped = true;
            return None;
        } else {
            byte
        };

        if self.len >= self.buf.len() {
            self.overflowed = true;
            return None;
        }
        self.buf[self.len] = b;
        self.len += 1;
        None
    }
}
