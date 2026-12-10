//! HDLC-Lite framing with RFC 1662 CRC-16/X.25 (FCS-16) for OpenThread Spinel UART/CDC.

pub const HDLC_FLAG: u8 = 0x7E;
pub const HDLC_ESCAPE: u8 = 0x7D;
pub const HDLC_ESCAPE_XOR: u8 = 0x20;
pub const HDLC_XON: u8 = 0x11;
pub const HDLC_XOFF: u8 = 0x13;
pub const HDLC_VENDOR_SPECIAL: u8 = 0xF8;

pub const FCS_INIT: u16 = 0xFFFF;
pub const FCS_GOOD: u16 = 0xF0B8;

pub const MAX_SPINEL_FRAME: usize = 300;
pub const MAX_HDLC_FRAME: usize = MAX_SPINEL_FRAME * 2 + 8;

/// Compile-time 16-entry nibble CRC-16/X.25 table (reflected polynomial 0x8408, 32 B flash).
const FCS16_NIBBLE: [u16; 16] = {
    let mut tbl = [0u16; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut crc = i as u16;
        let mut bit = 0;
        while bit < 4 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0x8408 } else { crc >> 1 };
            bit += 1;
        }
        tbl[i] = crc;
        i += 1;
    }
    tbl
};

#[inline(always)]
pub fn fcs_update(fcs: u16, byte: u8) -> u16 {
    let fcs = (fcs >> 4) ^ FCS16_NIBBLE[((fcs ^ byte as u16) & 0x0F) as usize];
    (fcs >> 4) ^ FCS16_NIBBLE[((fcs ^ (byte >> 4) as u16) & 0x0F) as usize]
}

#[inline]
fn needs_escape(b: u8) -> bool {
    matches!(
        b,
        HDLC_FLAG | HDLC_ESCAPE | HDLC_XON | HDLC_XOFF | HDLC_VENDOR_SPECIAL
    )
}

/// Encode a Spinel payload into an HDLC-Lite frame with 16-bit FCS.
/// Uses a single upfront capacity check on the common path (`out.len() >= payload.len()*2 + 6`)
/// to eliminate per-byte bounds checking inside the hot Spinel RX/TX encode loop.
pub fn encode_hdlc(payload: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.len() >= payload.len() * 2 + 6 {
        let mut pos = 0usize;
        out[pos] = HDLC_FLAG;
        pos += 1;

        let mut fcs = FCS_INIT;
        for &b in payload {
            fcs = fcs_update(fcs, b);
            if needs_escape(b) {
                out[pos] = HDLC_ESCAPE;
                out[pos + 1] = b ^ HDLC_ESCAPE_XOR;
                pos += 2;
            } else {
                out[pos] = b;
                pos += 1;
            }
        }

        let final_fcs = !fcs;
        for fb in [(final_fcs & 0xFF) as u8, ((final_fcs >> 8) & 0xFF) as u8] {
            if needs_escape(fb) {
                out[pos] = HDLC_ESCAPE;
                out[pos + 1] = fb ^ HDLC_ESCAPE_XOR;
                pos += 2;
            } else {
                out[pos] = fb;
                pos += 1;
            }
        }
        out[pos] = HDLC_FLAG;
        return Some(pos + 1);
    }

    // Fallback tight-buffer path with per-byte bounds checks
    let mut pos = 0usize;
    let push_raw = |b: u8, buf: &mut [u8], p: &mut usize| -> Option<()> {
        if *p >= buf.len() {
            return None;
        }
        buf[*p] = b;
        *p += 1;
        Some(())
    };
    let push_escaped = |b: u8, buf: &mut [u8], p: &mut usize| -> Option<()> {
        if needs_escape(b) {
            push_raw(HDLC_ESCAPE, buf, p)?;
            push_raw(b ^ HDLC_ESCAPE_XOR, buf, p)
        } else {
            push_raw(b, buf, p)
        }
    };

    push_raw(HDLC_FLAG, out, &mut pos)?;
    let mut fcs = FCS_INIT;
    for &b in payload {
        fcs = fcs_update(fcs, b);
        push_escaped(b, out, &mut pos)?;
    }
    let final_fcs = !fcs;
    push_escaped((final_fcs & 0xFF) as u8, out, &mut pos)?;
    push_escaped(((final_fcs >> 8) & 0xFF) as u8, out, &mut pos)?;
    push_raw(HDLC_FLAG, out, &mut pos)?;
    Some(pos)
}

/// Stateful zero-allocation byte-by-byte HDLC-Lite decoder.
pub struct HdlcDecoder {
    buf: [u8; MAX_SPINEL_FRAME],
    len: usize,
    last_len: usize,
    fcs: u16,
    escaped: bool,
    overflowed: bool,
    pub bad_fcs_count: u32,
}

impl Default for HdlcDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HdlcDecoder {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_SPINEL_FRAME],
            len: 0,
            last_len: 0,
            fcs: 0,
            escaped: false,
            overflowed: false,
            bad_fcs_count: 0,
        }
    }

    pub fn last_valid_frame(&self) -> Option<&[u8]> {
        if self.last_len > 0 {
            Some(&self.buf[..self.last_len])
        } else {
            None
        }
    }

    fn reset_frame(&mut self) {
        self.len = 0;
        self.fcs = FCS_INIT;
        self.escaped = false;
        self.overflowed = false;
    }

    /// Feed one byte from CDC 1. When a complete valid HDLC frame ends, returns `Some(payload_slice)`.
    pub fn feed(&mut self, byte: u8) -> Option<&[u8]> {
        if byte == HDLC_FLAG {
            let valid_len = if !self.overflowed && self.len >= 3 && self.fcs == FCS_GOOD {
                Some(self.len - 2)
            } else {
                if self.len > 0 && !self.overflowed {
                    self.bad_fcs_count = self.bad_fcs_count.wrapping_add(1);
                }
                None
            };
            self.last_len = valid_len.unwrap_or(0);
            self.reset_frame();
            return valid_len.map(|n| &self.buf[..n]);
        }

        if self.overflowed {
            return None;
        }

        if self.len == 0 {
            self.fcs = FCS_INIT;
        }
        let b = if self.escaped {
            self.escaped = false;
            byte ^ HDLC_ESCAPE_XOR
        } else if byte == HDLC_ESCAPE {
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
        self.fcs = fcs_update(self.fcs, b);
        None
    }
}
