//! Zero-allocation IEEE 802.15.4-2006 / 2015 MAC frame parser, builder,
//! Imm-ACK / Enh-ACK generator, and standard nonce helpers.

use crate::aes_ccm::{
    ccm_star_open, ccm_star_seal, ccm_star_seal_with_key, Aes128Key, CcmError,
};

pub const MAX_PSDU_LEN: usize = 127;
pub const FCS_LEN: usize = 2;
pub const MAX_PHY_PAYLOAD_LEN: usize = MAX_PSDU_LEN - FCS_LEN;
pub const BROADCAST_PAN_ID: u16 = 0xFFFF;
pub const BROADCAST_SHORT_ADDR: u16 = 0xFFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TooShort,
    TooLong,
    InvalidAddrMode,
    InvalidSecurityHeader,
    UnsupportedFrameType,
    BufferTooSmall,
    Crypto(CcmError),
}

impl From<CcmError> for FrameError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Beacon = 0,
    Data = 1,
    Ack = 2,
    Command = 3,
}

impl FrameType {
    pub fn from_bits(v: u8) -> Result<Self, FrameError> {
        match v & 0x07 {
            0 => Ok(Self::Beacon),
            1 => Ok(Self::Data),
            2 => Ok(Self::Ack),
            3 => Ok(Self::Command),
            _ => Err(FrameError::UnsupportedFrameType),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameVersion {
    Ieee2003 = 0,
    Ieee2006 = 1,
    Ieee2015 = 2,
    Reserved = 3,
}

impl FrameVersion {
    pub fn from_bits(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Ieee2003,
            1 => Self::Ieee2006,
            2 => Self::Ieee2015,
            _ => Self::Reserved,
        }
    }
}

/// Wire-order IEEE 802.15.4 address (Extended is stored in little-endian wire order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAddr {
    None,
    Short(u16),
    Extended([u8; 8]),
}

impl MacAddr {
    pub fn mode_bits(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Short(_) => 2,
            Self::Extended(_) => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fcf {
    pub frame_type: FrameType,
    pub security_enabled: bool,
    pub frame_pending: bool,
    pub ack_request: bool,
    pub pan_id_compression: bool,
    pub seq_num_suppression: bool,
    pub ie_present: bool,
    pub dest_addr_mode: u8,
    pub version: FrameVersion,
    pub src_addr_mode: u8,
}

impl Fcf {
    pub fn parse(raw: u16) -> Result<Self, FrameError> {
        let frame_type = FrameType::from_bits((raw & 0x0007) as u8)?;
        let dest_addr_mode = ((raw >> 10) & 0x03) as u8;
        let src_addr_mode = ((raw >> 14) & 0x03) as u8;
        if dest_addr_mode == 1 || src_addr_mode == 1 {
            return Err(FrameError::InvalidAddrMode);
        }
        Ok(Self {
            frame_type,
            security_enabled: (raw & (1 << 3)) != 0,
            frame_pending: (raw & (1 << 4)) != 0,
            ack_request: (raw & (1 << 5)) != 0,
            pan_id_compression: (raw & (1 << 6)) != 0,
            seq_num_suppression: (raw & (1 << 8)) != 0,
            ie_present: (raw & (1 << 9)) != 0,
            dest_addr_mode,
            version: FrameVersion::from_bits(((raw >> 12) & 0x03) as u8),
            src_addr_mode,
        })
    }

    pub fn to_u16(&self) -> u16 {
        let mut raw = (self.frame_type as u16) & 0x07;
        if self.security_enabled {
            raw |= 1 << 3;
        }
        if self.frame_pending {
            raw |= 1 << 4;
        }
        if self.ack_request {
            raw |= 1 << 5;
        }
        if self.pan_id_compression {
            raw |= 1 << 6;
        }
        if self.seq_num_suppression {
            raw |= 1 << 8;
        }
        if self.ie_present {
            raw |= 1 << 9;
        }
        raw |= ((self.dest_addr_mode as u16) & 0x03) << 10;
        raw |= ((self.version as u16) & 0x03) << 12;
        raw |= ((self.src_addr_mode as u16) & 0x03) << 14;
        raw
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxSecurityHeader {
    pub sec_level: u8,
    pub key_id_mode: u8,
    pub frame_counter_suppression: bool,
    pub frame_counter: u32,
    pub key_source: [u8; 8],
    pub key_source_len: u8,
    pub key_index: u8,
    pub encoded_len: usize,
}

impl AuxSecurityHeader {
    pub fn mic_len(&self) -> usize {
        match self.sec_level & 0x03 {
            0 => 0,
            1 => 4,
            2 => 8,
            3 => 16,
            _ => 0,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        (self.sec_level & 0x04) != 0
    }

    pub fn parse(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.is_empty() {
            return Err(FrameError::TooShort);
        }
        let sc = buf[0];
        let sec_level = sc & 0x07;
        let key_id_mode = (sc >> 3) & 0x03;
        let frame_counter_suppression = (sc & (1 << 5)) != 0;

        let mut pos = 1usize;
        let frame_counter = if frame_counter_suppression {
            0
        } else {
            if buf.len() < pos + 4 {
                return Err(FrameError::TooShort);
            }
            let fc = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            fc
        };

        let mut key_source = [0u8; 8];
        let mut key_source_len = 0u8;
        let mut key_index = 0u8;

        match key_id_mode {
            0 => {}
            1 => {
                if buf.len() < pos + 1 {
                    return Err(FrameError::TooShort);
                }
                key_index = buf[pos];
                pos += 1;
            }
            2 => {
                if buf.len() < pos + 5 {
                    return Err(FrameError::TooShort);
                }
                key_source[..4].copy_from_slice(&buf[pos..pos + 4]);
                key_source_len = 4;
                key_index = buf[pos + 4];
                pos += 5;
            }
            3 => {
                if buf.len() < pos + 9 {
                    return Err(FrameError::TooShort);
                }
                key_source.copy_from_slice(&buf[pos..pos + 8]);
                key_source_len = 8;
                key_index = buf[pos + 8];
                pos += 9;
            }
            _ => return Err(FrameError::InvalidSecurityHeader),
        }

        Ok(Self {
            sec_level,
            key_id_mode,
            frame_counter_suppression,
            frame_counter,
            key_source,
            key_source_len,
            key_index,
            encoded_len: pos,
        })
    }

    pub fn write(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let mut needed = 1usize;
        if !self.frame_counter_suppression {
            needed += 4;
        }
        needed += match self.key_id_mode {
            0 => 0,
            1 => 1,
            2 => 5,
            3 => 9,
            _ => return Err(FrameError::InvalidSecurityHeader),
        };
        if out.len() < needed {
            return Err(FrameError::BufferTooSmall);
        }

        let mut sc = (self.sec_level & 0x07) | ((self.key_id_mode & 0x03) << 3);
        if self.frame_counter_suppression {
            sc |= 1 << 5;
        }
        out[0] = sc;
        let mut pos = 1usize;
        if !self.frame_counter_suppression {
            out[pos..pos + 4].copy_from_slice(&self.frame_counter.to_le_bytes());
            pos += 4;
        }
        match self.key_id_mode {
            0 => {}
            1 => {
                out[pos] = self.key_index;
                pos += 1;
            }
            2 => {
                out[pos..pos + 4].copy_from_slice(&self.key_source[..4]);
                out[pos + 4] = self.key_index;
                pos += 5;
            }
            3 => {
                out[pos..pos + 8].copy_from_slice(&self.key_source);
                out[pos + 8] = self.key_index;
                pos += 9;
            }
            _ => unreachable!(),
        }
        Ok(pos)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacHeader {
    pub fcf: Fcf,
    pub seq: Option<u8>,
    pub dest_pan: Option<u16>,
    pub dest_addr: MacAddr,
    pub src_pan: Option<u16>,
    pub src_addr: MacAddr,
    pub aux_sec: Option<AuxSecurityHeader>,
    /// Offset where MAC payload (or IEs, if present) begins.
    pub header_len: usize,
}

/// Determine (dest_pan_present, src_pan_present) per IEEE 802.15.4-2006 & 2015 Table 7-2.
fn pan_id_presence(fcf: &Fcf) -> (bool, bool) {
    let dst = fcf.dest_addr_mode != 0;
    let src = fcf.src_addr_mode != 0;
    let cmp = fcf.pan_id_compression;

    if fcf.version == FrameVersion::Ieee2015 {
        match (fcf.dest_addr_mode, fcf.src_addr_mode, cmp) {
            (0, 0, false) => (false, false),
            (0, 0, true) => (true, false),
            (2 | 3, 0, false) => (true, false),
            (2 | 3, 0, true) => (false, false),
            (0, 2 | 3, false) => (false, true),
            (0, 2 | 3, true) => (false, false),
            (3, 3, false) => (true, false),
            (3, 3, true) => (false, false),
            (2, 2, false) | (2, 3, false) | (3, 2, false) => (true, true),
            (2, 2, true) | (2, 3, true) | (3, 2, true) => (true, false),
            _ => (false, false),
        }
    } else {
        let dest_pan = dst;
        let src_pan = src && !(dst && cmp);
        (dest_pan, src_pan)
    }
}

impl MacHeader {
    /// Parse an IEEE 802.15.4 MAC header from `psdu` (may include or omit the trailing 2-byte FCS).
    pub fn parse(psdu: &[u8]) -> Result<Self, FrameError> {
        if psdu.len() < 2 {
            return Err(FrameError::TooShort);
        }
        let fcf = Fcf::parse(u16::from_le_bytes([psdu[0], psdu[1]]))?;
        let mut pos = 2usize;

        let seq = if fcf.version == FrameVersion::Ieee2015 && fcf.seq_num_suppression {
            None
        } else {
            if psdu.len() < pos + 1 {
                return Err(FrameError::TooShort);
            }
            let s = psdu[pos];
            pos += 1;
            Some(s)
        };

        let (has_dest_pan, has_src_pan) = pan_id_presence(&fcf);

        let dest_pan = if has_dest_pan {
            if psdu.len() < pos + 2 {
                return Err(FrameError::TooShort);
            }
            let pan = u16::from_le_bytes([psdu[pos], psdu[pos + 1]]);
            pos += 2;
            Some(pan)
        } else {
            None
        };

        let dest_addr = match fcf.dest_addr_mode {
            0 => MacAddr::None,
            2 => {
                if psdu.len() < pos + 2 {
                    return Err(FrameError::TooShort);
                }
                let a = u16::from_le_bytes([psdu[pos], psdu[pos + 1]]);
                pos += 2;
                MacAddr::Short(a)
            }
            3 => {
                if psdu.len() < pos + 8 {
                    return Err(FrameError::TooShort);
                }
                let mut ext = [0u8; 8];
                ext.copy_from_slice(&psdu[pos..pos + 8]);
                pos += 8;
                MacAddr::Extended(ext)
            }
            _ => return Err(FrameError::InvalidAddrMode),
        };

        let src_pan = if has_src_pan {
            if psdu.len() < pos + 2 {
                return Err(FrameError::TooShort);
            }
            let pan = u16::from_le_bytes([psdu[pos], psdu[pos + 1]]);
            pos += 2;
            Some(pan)
        } else if fcf.pan_id_compression && dest_pan.is_some() && fcf.src_addr_mode != 0 {
            dest_pan
        } else {
            None
        };

        let src_addr = match fcf.src_addr_mode {
            0 => MacAddr::None,
            2 => {
                if psdu.len() < pos + 2 {
                    return Err(FrameError::TooShort);
                }
                let a = u16::from_le_bytes([psdu[pos], psdu[pos + 1]]);
                pos += 2;
                MacAddr::Short(a)
            }
            3 => {
                if psdu.len() < pos + 8 {
                    return Err(FrameError::TooShort);
                }
                let mut ext = [0u8; 8];
                ext.copy_from_slice(&psdu[pos..pos + 8]);
                pos += 8;
                MacAddr::Extended(ext)
            }
            _ => return Err(FrameError::InvalidAddrMode),
        };

        let aux_sec = if fcf.security_enabled {
            let aux = AuxSecurityHeader::parse(&psdu[pos..])?;
            pos += aux.encoded_len;
            Some(aux)
        } else {
            None
        };

        Ok(Self {
            fcf,
            seq,
            dest_pan,
            dest_addr,
            src_pan,
            src_addr,
            aux_sec,
            header_len: pos,
        })
    }

    /// Serialize this MAC header into `out`, returning the number of bytes written.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        if out.len() < 2 {
            return Err(FrameError::BufferTooSmall);
        }
        let mut fcf = self.fcf;
        fcf.dest_addr_mode = self.dest_addr.mode_bits();
        fcf.src_addr_mode = self.src_addr.mode_bits();
        fcf.security_enabled = self.aux_sec.is_some();

        let raw_fcf = fcf.to_u16();
        out[0..2].copy_from_slice(&raw_fcf.to_le_bytes());
        let mut pos = 2usize;

        if !(fcf.version == FrameVersion::Ieee2015 && fcf.seq_num_suppression) {
            if out.len() < pos + 1 {
                return Err(FrameError::BufferTooSmall);
            }
            out[pos] = self.seq.unwrap_or(0);
            pos += 1;
        }

        let (has_dest_pan, has_src_pan) = pan_id_presence(&fcf);

        if has_dest_pan {
            if out.len() < pos + 2 {
                return Err(FrameError::BufferTooSmall);
            }
            let pan = self.dest_pan.unwrap_or(BROADCAST_PAN_ID);
            out[pos..pos + 2].copy_from_slice(&pan.to_le_bytes());
            pos += 2;
        }

        match self.dest_addr {
            MacAddr::None => {}
            MacAddr::Short(a) => {
                if out.len() < pos + 2 {
                    return Err(FrameError::BufferTooSmall);
                }
                out[pos..pos + 2].copy_from_slice(&a.to_le_bytes());
                pos += 2;
            }
            MacAddr::Extended(ext) => {
                if out.len() < pos + 8 {
                    return Err(FrameError::BufferTooSmall);
                }
                out[pos..pos + 8].copy_from_slice(&ext);
                pos += 8;
            }
        }

        if has_src_pan {
            if out.len() < pos + 2 {
                return Err(FrameError::BufferTooSmall);
            }
            let pan = self.src_pan.unwrap_or(BROADCAST_PAN_ID);
            out[pos..pos + 2].copy_from_slice(&pan.to_le_bytes());
            pos += 2;
        }

        match self.src_addr {
            MacAddr::None => {}
            MacAddr::Short(a) => {
                if out.len() < pos + 2 {
                    return Err(FrameError::BufferTooSmall);
                }
                out[pos..pos + 2].copy_from_slice(&a.to_le_bytes());
                pos += 2;
            }
            MacAddr::Extended(ext) => {
                if out.len() < pos + 8 {
                    return Err(FrameError::BufferTooSmall);
                }
                out[pos..pos + 8].copy_from_slice(&ext);
                pos += 8;
            }
        }

        if let Some(aux) = &self.aux_sec {
            pos += aux.write(&mut out[pos..])?;
        }

        Ok(pos)
    }

    /// Return the effective destination PAN ID (explicit or implied).
    pub fn effective_dest_pan(&self) -> Option<u16> {
        self.dest_pan
    }

    /// Return true if this frame requires an IEEE 802.15.4-2015 Enhanced ACK
    /// (frame version 2015) rather than a 3-byte Immediate ACK.
    pub fn requires_enh_ack(&self) -> bool {
        self.fcf.ack_request && self.fcf.version == FrameVersion::Ieee2015
    }
}

/// Build an IEEE 802.15.4-2006 Immediate ACK (3-byte body + 2-byte FCS = 5-byte PSDU).
/// Returns total PSDU length (5) with FCS computed in bytes 3..5.
pub fn build_imm_ack(seq: u8, frame_pending: bool, out: &mut [u8]) -> Result<usize, FrameError> {
    if out.len() < 5 {
        return Err(FrameError::BufferTooSmall);
    }
    let fcf = Fcf {
        frame_type: FrameType::Ack,
        security_enabled: false,
        frame_pending,
        ack_request: false,
        pan_id_compression: false,
        seq_num_suppression: false,
        ie_present: false,
        dest_addr_mode: 0,
        version: FrameVersion::Ieee2003,
        src_addr_mode: 0,
    };
    out[0..2].copy_from_slice(&fcf.to_u16().to_le_bytes());
    out[2] = seq;
    let fcs = ieee802154_fcs(&out[0..3]);
    out[3..5].copy_from_slice(&fcs.to_le_bytes());
    Ok(5)
}

/// Parameters for building an IEEE 802.15.4-2015 Enhanced ACK (used by Thread 1.2+ / Matter).
#[derive(Debug, Clone, Copy)]
pub struct EnhAckSecurity<'a> {
    pub key: &'a [u8; 16],
    /// Local extended address in **little-endian** wire order.
    pub local_ext_addr_le: [u8; 8],
    pub frame_counter: u32,
    pub key_index: u8,
    pub sec_level: u8,
}

/// Encode an IEEE 802.15.4-2015 CSL Header IE (Element ID `0x1A`, length = 4 bytes)
/// for Thread 1.2/1.4 Coordinated Sampled Listening Enh-ACK injection:
/// `[0x04, 0x0D, phase_lo, phase_hi, period_lo, period_hi]`.
#[inline]
pub fn encode_csl_ie(phase_ten_sym: u16, period_ten_sym: u16) -> [u8; 6] {
    let hdr: u16 = 4 | (0x1Au16 << 7);
    let h = hdr.to_le_bytes();
    let ph = phase_ten_sym.to_le_bytes();
    let pe = period_ten_sym.to_le_bytes();
    [h[0], h[1], ph[0], ph[1], pe[0], pe[1]]
}

/// Thread 1.2/1.4 Link Metrics Enh-ACK Probing flags (`SPINEL_PROP_RCP_ENH_ACK_PROBING`).
pub const LINK_METRIC_LQI: u8 = 0x02;
pub const LINK_METRIC_LINK_MARGIN: u8 = 0x04;
pub const LINK_METRIC_RSSI: u8 = 0x08;

/// Encode a Thread Vendor-Specific Header IE (Element ID `0x00`, Thread OUI `9B:B8:EA`,
/// Subtype `0x00`) carrying Enh-ACK Link Metrics (`LQI`, `Link Margin`, `RSSI`).
/// Returns encoded byte length (0 if `metrics_flags` requests no supported metrics).
pub fn encode_thread_link_metrics_ie(
    metrics_flags: u8,
    rx_lqi: u8,
    rx_rssi_dbm: i8,
    out: &mut [u8],
) -> usize {
    let mut vals = [0u8; 3];
    let mut n = 0usize;
    if (metrics_flags & LINK_METRIC_LQI) != 0 {
        vals[n] = rx_lqi;
        n += 1;
    }
    if (metrics_flags & LINK_METRIC_LINK_MARGIN) != 0 {
        // Noise floor = -100 dBm, scaled linearly across 0..130 dB -> 0..255 per Thread 1.2+ spec
        let margin = (rx_rssi_dbm as i32 - (-100)).clamp(0, 130);
        vals[n] = ((margin * 255) / 130) as u8;
        n += 1;
    }
    if (metrics_flags & LINK_METRIC_RSSI) != 0 {
        // RSSI in [-130, 0] dBm scaled linearly to 0..255 per Thread 1.2+ spec
        let scaled = (rx_rssi_dbm as i32 + 130).clamp(0, 130);
        vals[n] = ((scaled * 255) / 130) as u8;
        n += 1;
    }
    if n == 0 || out.len() < 2 + 4 + n {
        return 0;
    }
    let content_len = (4 + n) as u16; // OUI(3) + Subtype(1) + metrics(n)
    // Header IE: length(7b) | id=0x00 Vendor Specific (8b<<7) | type=0 (1b<<15)
    let hdr = content_len.to_le_bytes();
    out[0] = hdr[0];
    out[1] = hdr[1];
    out[2] = 0x9B;
    out[3] = 0xB8;
    out[4] = 0xEA;
    out[5] = 0x00; // Subtype 0 = Enh-ACK Link Metrics
    out[6..6 + n].copy_from_slice(&vals[..n]);
    6 + n
}

/// Build an IEEE 802.15.4-2015 Enhanced ACK in response to `rx_hdr`.
/// Writes PSDU including trailing 2-byte FCS and returns total PSDU length.
pub fn build_enh_ack(
    rx_hdr: &MacHeader,
    frame_pending: bool,
    header_ies: &[u8],
    security: Option<EnhAckSecurity<'_>>,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let dst_addr = rx_hdr.src_addr;
    let dst_pan = rx_hdr.src_pan.or(rx_hdr.dest_pan);
    let pan_id_compression = match dst_addr {
        MacAddr::None => dst_pan.is_some(),
        MacAddr::Short(_) | MacAddr::Extended(_) => dst_pan.is_none(),
    };
    let ie_present = !header_ies.is_empty();

    let aux_sec = security.map(|s| AuxSecurityHeader {
        sec_level: s.sec_level,
        key_id_mode: 1,
        frame_counter_suppression: false,
        frame_counter: s.frame_counter,
        key_source: [0u8; 8],
        key_source_len: 0,
        key_index: s.key_index,
        encoded_len: 6,
    });

    let hdr = MacHeader {
        fcf: Fcf {
            frame_type: FrameType::Ack,
            security_enabled: aux_sec.is_some(),
            frame_pending,
            ack_request: false,
            pan_id_compression,
            seq_num_suppression: rx_hdr.seq.is_none(),
            ie_present,
            dest_addr_mode: dst_addr.mode_bits(),
            version: FrameVersion::Ieee2015,
            src_addr_mode: 0,
        },
        seq: rx_hdr.seq,
        dest_pan: dst_pan,
        dest_addr: dst_addr,
        src_pan: None,
        src_addr: MacAddr::None,
        aux_sec,
        header_len: 0,
    };

    let hdr_len = hdr.write(out)?;
    let mut pos = hdr_len;

    if ie_present {
        if out.len() < pos + header_ies.len() {
            return Err(FrameError::BufferTooSmall);
        }
        out[pos..pos + header_ies.len()].copy_from_slice(header_ies);
        pos += header_ies.len();
    }

    if let Some(sec) = security {
        let mic_len = aux_sec.unwrap().mic_len();
        if out.len() < pos + mic_len + FCS_LEN {
            return Err(FrameError::BufferTooSmall);
        }
        let nonce = ieee802154_nonce_from_le(&sec.local_ext_addr_le, sec.frame_counter, sec.sec_level);
        // Header + Header IEs are authenticated (AAD); payload is empty for Enh-ACK without payload IEs.
        let (aad_part, rest) = out.split_at_mut(pos);
        let mut empty_payload = [];
        ccm_star_seal(
            sec.key,
            &nonce,
            aad_part,
            &mut empty_payload,
            &mut rest[..mic_len],
            false,
        )?;
        pos += mic_len;
    }

    if out.len() < pos + FCS_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    let fcs = ieee802154_fcs(&out[..pos]);
    out[pos..pos + FCS_LEN].copy_from_slice(&fcs.to_le_bytes());
    Ok(pos + FCS_LEN)
}

/// Fast-path Enh-ACK builder using a pre-expanded `Aes128Key` (zero key-schedule overhead in ISR!).
pub fn build_enh_ack_with_key(
    rx_hdr: &MacHeader,
    frame_pending: bool,
    header_ies: &[u8],
    security: Option<(&Aes128Key, [u8; 8], u32, u8, u8)>,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let dst_addr = rx_hdr.src_addr;
    let dst_pan = match rx_hdr.src_pan.or(rx_hdr.dest_pan) {
        Some(p) => Some(p),
        None => None,
    };
    let pan_id_compression = match dst_addr {
        MacAddr::None => dst_pan.is_some(),
        MacAddr::Short(_) | MacAddr::Extended(_) => dst_pan.is_none(),
    };
    let aux_sec = security.map(|(_, _, fc, key_index, sec_level)| AuxSecurityHeader {
        sec_level,
        key_id_mode: 1,
        frame_counter_suppression: false,
        frame_counter: fc,
        key_source: [0; 8],
        key_source_len: 0,
        key_index,
        encoded_len: 6,
    });
    let ie_present = !header_ies.is_empty();
    let hdr = MacHeader {
        fcf: Fcf {
            frame_type: FrameType::Ack,
            security_enabled: aux_sec.is_some(),
            frame_pending,
            ack_request: false,
            pan_id_compression,
            seq_num_suppression: rx_hdr.seq.is_none(),
            ie_present,
            dest_addr_mode: dst_addr.mode_bits(),
            version: FrameVersion::Ieee2015,
            src_addr_mode: 0,
        },
        seq: rx_hdr.seq,
        dest_pan: dst_pan,
        dest_addr: dst_addr,
        src_pan: None,
        src_addr: MacAddr::None,
        aux_sec,
        header_len: 0,
    };
    let hdr_len = hdr.write(out)?;
    let mut pos = hdr_len;
    if ie_present {
        if out.len() < pos + header_ies.len() {
            return Err(FrameError::BufferTooSmall);
        }
        out[pos..pos + header_ies.len()].copy_from_slice(header_ies);
        pos += header_ies.len();
    }
    if let Some((ek, ext_le, fc, _, sec_level)) = security {
        let mic_len = aux_sec.unwrap().mic_len();
        if out.len() < pos + mic_len + FCS_LEN {
            return Err(FrameError::BufferTooSmall);
        }
        let nonce = ieee802154_nonce_from_le(&ext_le, fc, sec_level);
        let (aad_part, rest) = out.split_at_mut(pos);
        let mut empty_payload = [];
        ccm_star_seal_with_key(ek, &nonce, aad_part, &mut empty_payload, &mut rest[..mic_len], false)?;
        pos += mic_len;
    }
    if out.len() < pos + FCS_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    let fcs = ieee802154_fcs(&out[..pos]);
    out[pos..pos + FCS_LEN].copy_from_slice(&fcs.to_le_bytes());
    Ok(pos + FCS_LEN)
}

/// Construct the 13-byte IEEE 802.15.4-2006/2015 CCM* nonce from a wire-order (LE) extended address.
/// Per IEEE 802.15.4 Annex B.4.1: ExtAddr (MSB-first / big-endian) || FrameCounter (BE) || SecLevel.
pub fn ieee802154_nonce_from_le(ext_addr_le: &[u8; 8], frame_counter: u32, sec_level: u8) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    for i in 0..8 {
        nonce[i] = ext_addr_le[7 - i];
    }
    nonce[8..12].copy_from_slice(&frame_counter.to_be_bytes());
    nonce[12] = sec_level & 0x07;
    nonce
}

/// Construct the 13-byte IEEE 802.15.4 CCM* nonce when the extended address is already big-endian (EUI-64 order).
pub fn ieee802154_nonce_from_be(ext_addr_be: &[u8; 8], frame_counter: u32, sec_level: u8) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(ext_addr_be);
    nonce[8..12].copy_from_slice(&frame_counter.to_be_bytes());
    nonce[12] = sec_level & 0x07;
    nonce
}

/// Construct the 13-byte Zigbee NWK/APS CCM* nonce (Zigbee Spec §4.5.2.2).
/// Per Zigbee: SourceIEEE (LE wire order) || FrameCounter (LE) || SecurityControl.
pub fn zigbee_nonce(src_ext_addr_le: &[u8; 8], frame_counter: u32, sec_control: u8) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(src_ext_addr_le);
    nonce[8..12].copy_from_slice(&frame_counter.to_le_bytes());
    nonce[12] = sec_control;
    nonce
}

/// Encrypt & authenticate an IEEE 802.15.4 secured frame in place (without FCS).
/// `frame_buf[..hdr_len]` is the MAC header (AAD), `frame_buf[hdr_len..hdr_len + payload_len]`
/// is plaintext payload, and `mic_len` bytes are written immediately after payload.
/// Returns `hdr_len + payload_len + mic_len`.
/// Fast-path IEEE 802.15.4 frame encryption using a pre-expanded `Aes128Key`.
pub fn secure_ieee802154_frame_with_key(
    frame_buf: &mut [u8],
    hdr_len: usize,
    payload_len: usize,
    ek: &Aes128Key,
    src_ext_addr_le: &[u8; 8],
    frame_counter: u32,
    sec_level: u8,
) -> Result<usize, FrameError> {
    let mic_len = match sec_level & 0x03 {
        0 => 0,
        1 => 4,
        2 => 8,
        3 => 16,
        _ => 0,
    };
    let encrypt = (sec_level & 0x04) != 0;
    let total = hdr_len + payload_len + mic_len;
    if frame_buf.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    let nonce = ieee802154_nonce_from_le(src_ext_addr_le, frame_counter, sec_level);
    let (aad, rest) = frame_buf.split_at_mut(hdr_len);
    let (payload, mic_rest) = rest.split_at_mut(payload_len);
    if encrypt {
        ccm_star_seal_with_key(ek, &nonce, aad, payload, &mut mic_rest[..mic_len], true)?;
    } else {
        let mut combined = [0u8; MAX_PSDU_LEN];
        let comb_len = hdr_len + payload_len;
        if comb_len > combined.len() {
            return Err(FrameError::TooLong);
        }
        combined[..hdr_len].copy_from_slice(aad);
        combined[hdr_len..comb_len].copy_from_slice(payload);
        let mut empty = [];
        ccm_star_seal_with_key(ek, &nonce, &combined[..comb_len], &mut empty, &mut mic_rest[..mic_len], false)?;
    }
    Ok(total)
}

pub fn secure_ieee802154_frame(
    frame_buf: &mut [u8],
    hdr_len: usize,
    payload_len: usize,
    key: &[u8; 16],
    src_ext_addr_le: &[u8; 8],
    frame_counter: u32,
    sec_level: u8,
) -> Result<usize, FrameError> {
    let ek = Aes128Key::new(key);
    secure_ieee802154_frame_with_key(frame_buf, hdr_len, payload_len, &ek, src_ext_addr_le, frame_counter, sec_level)
}

/// Decrypt & verify an IEEE 802.15.4 secured frame in place (without FCS).
/// Returns `payload_len` on success.
pub fn unsecure_ieee802154_frame(
    frame_buf: &mut [u8],
    hdr_len: usize,
    total_len_no_fcs: usize,
    key: &[u8; 16],
    src_ext_addr_le: &[u8; 8],
    frame_counter: u32,
    sec_level: u8,
) -> Result<usize, FrameError> {
    let mic_len = match sec_level & 0x03 {
        0 => 0,
        1 => 4,
        2 => 8,
        3 => 16,
        _ => 0,
    };
    if total_len_no_fcs < hdr_len + mic_len || frame_buf.len() < total_len_no_fcs {
        return Err(FrameError::TooShort);
    }
    let payload_len = total_len_no_fcs - hdr_len - mic_len;
    let encrypt = (sec_level & 0x04) != 0;
    let nonce = ieee802154_nonce_from_le(src_ext_addr_le, frame_counter, sec_level);
    let (aad, rest) = frame_buf.split_at_mut(hdr_len);
    let (payload, mic_rest) = rest.split_at_mut(payload_len);
    let mic = &mic_rest[..mic_len];
    if encrypt {
        ccm_star_open(key, &nonce, aad, payload, mic, true)?;
    } else {
        let mut combined = [0u8; MAX_PSDU_LEN];
        let comb_len = hdr_len + payload_len;
        combined[..hdr_len].copy_from_slice(aad);
        combined[hdr_len..comb_len].copy_from_slice(payload);
        let mut empty = [];
        ccm_star_open(key, &nonce, &combined[..comb_len], &mut empty, mic, false)?;
    }
    Ok(payload_len)
}

/// Compile-time 16-entry nibble CRC-16/CCITT-KERMIT table (reflected polynomial 0x8408, 32 B flash).
const CRC16_NIBBLE: [u16; 16] = {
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

/// IEEE 802.15.4 16-bit ITU-T CRC (FCS) — reflected polynomial 0x8408, initial 0x0000.
pub fn ieee802154_fcs(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc = (crc >> 4) ^ CRC16_NIBBLE[((crc ^ b as u16) & 0x0F) as usize];
        crc = (crc >> 4) ^ CRC16_NIBBLE[((crc ^ (b >> 4) as u16) & 0x0F) as usize];
    }
    crc
}
