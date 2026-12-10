//! Wear-leveled 256-byte flash row NV persistence format for ConBee II `nvmem`
//! (`0x0003EF00..0x0003FCFF` = 14 rows of 256 bytes each).
//!
//! Version 2 extends the unused tail (`bytes 74..252`) with variable-length packed
//! device records (11 B for standard devices, 27 B for devices with unique TCLK link keys)
//! while remaining 100% backward-compatible when decoding existing Version 1 rows.

pub const NV_ROW_SIZE: usize = 256;
pub const NV_NUM_SLOTS: usize = 14;
pub const NV_MAGIC: u32 = 0x5A42_4E56; // "ZBNV"
pub const NV_VERSION_V1: u16 = 1;
pub const NV_VERSION: u16 = 2;
pub const NV_MAX_DEVICES: usize = 12;

const NV_DEV_FLAG_RX_ON: u8 = 0x01;
const NV_DEV_FLAG_UNIQUE_KEY: u8 = 0x02;

/// Compact persistent record for a joined Zigbee device & optional unique Trust Center Link Key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvDeviceRecord {
    pub short_addr: u16,
    pub ext_addr_le: [u8; 8],
    pub rx_on_when_idle: bool,
    pub has_unique_link_key: bool,
    pub link_key: [u8; 16],
}

impl NvDeviceRecord {
    pub const fn zeroed() -> Self {
        Self {
            short_addr: 0,
            ext_addr_le: [0u8; 8],
            rx_on_when_idle: false,
            has_unique_link_key: false,
            link_key: [0u8; 16],
        }
    }

    pub const fn empty() -> Self {
        Self {
            short_addr: 0xFFFF,
            ext_addr_le: [0u8; 8],
            rx_on_when_idle: true,
            has_unique_link_key: false,
            link_key: *b"ZigBeeAlliance09",
        }
    }
}

/// Compact persistent coordinator state serialized into a single 256-byte flash row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvState {
    pub generation: u32,
    pub pan_id: u16,
    pub short_addr: u16,
    pub channel: u8,
    pub nwk_update_id: u8,
    pub key_seq_num: u8,
    pub security_mode: u8,
    pub ext_pan_id: [u8; 8],
    pub aps_ext_pan_id: [u8; 8],
    pub nwk_key: [u8; 16],
    pub tc_link_key: [u8; 16],
    pub nwk_frame_counter: u32,
    pub next_short_addr: u16,
    pub device_count: u8,
    pub devices: [NvDeviceRecord; NV_MAX_DEVICES],
}

impl NvState {
    pub const fn zeroed() -> Self {
        Self {
            generation: 0,
            pan_id: 0,
            short_addr: 0,
            channel: 0,
            nwk_update_id: 0,
            key_seq_num: 0,
            security_mode: 0,
            ext_pan_id: [0u8; 8],
            aps_ext_pan_id: [0u8; 8],
            nwk_key: [0u8; 16],
            tc_link_key: [0u8; 16],
            nwk_frame_counter: 0,
            next_short_addr: 0,
            device_count: 0,
            devices: [NvDeviceRecord::zeroed(); NV_MAX_DEVICES],
        }
    }

    pub const fn default_with_eui64(eui64_le: [u8; 8]) -> Self {
        Self {
            generation: 0,
            pan_id: 0x1A62,
            short_addr: 0x0000,
            channel: 15,
            nwk_update_id: 0,
            key_seq_num: 0,
            security_mode: 3,
            ext_pan_id: eui64_le,
            aps_ext_pan_id: [0u8; 8],
            nwk_key: [
                0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A,
                0x0C, 0x0D,
            ],
            tc_link_key: *b"ZigBeeAlliance09",
            nwk_frame_counter: 0x1000,
            next_short_addr: 0x1001,
            device_count: 0,
            devices: [NvDeviceRecord::empty(); NV_MAX_DEVICES],
        }
    }

    pub fn encode(&self, out: &mut [u8; NV_ROW_SIZE]) {
        *out = [0xFFu8; NV_ROW_SIZE];
        out[0..4].copy_from_slice(&NV_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&NV_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..12].copy_from_slice(&self.generation.to_le_bytes());
        out[12..14].copy_from_slice(&self.pan_id.to_le_bytes());
        out[14..16].copy_from_slice(&self.short_addr.to_le_bytes());
        out[16] = self.channel;
        out[17] = self.nwk_update_id;
        out[18] = self.key_seq_num;
        out[19] = self.security_mode;
        out[20..28].copy_from_slice(&self.ext_pan_id);
        out[28..36].copy_from_slice(&self.aps_ext_pan_id);
        out[36..52].copy_from_slice(&self.nwk_key);
        out[52..68].copy_from_slice(&self.tc_link_key);
        out[68..72].copy_from_slice(&self.nwk_frame_counter.to_le_bytes());
        out[72..74].copy_from_slice(&self.next_short_addr.to_le_bytes());

        // Variable-length packed device table in bytes 75..252 (177 B available)
        let mut pos = 75usize;
        let mut written = 0u8;
        let max_cnt = (self.device_count as usize).min(NV_MAX_DEVICES);
        for d in &self.devices[..max_cnt] {
            let needed = if d.has_unique_link_key { 27 } else { 11 };
            if pos + needed > 252 {
                break;
            }
            let mut flags = 0u8;
            if d.rx_on_when_idle {
                flags |= NV_DEV_FLAG_RX_ON;
            }
            if d.has_unique_link_key {
                flags |= NV_DEV_FLAG_UNIQUE_KEY;
            }
            out[pos] = flags;
            out[pos + 1..pos + 3].copy_from_slice(&d.short_addr.to_le_bytes());
            out[pos + 3..pos + 11].copy_from_slice(&d.ext_addr_le);
            pos += 11;
            if d.has_unique_link_key {
                out[pos..pos + 16].copy_from_slice(&d.link_key);
                pos += 16;
            }
            written += 1;
        }
        out[74] = written;

        let crc = crc32_ieee(&out[..252]);
        out[252..256].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn decode(row: &[u8; NV_ROW_SIZE]) -> Option<Self> {
        let magic = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        let ver = u16::from_le_bytes([row[4], row[5]]);
        if magic != NV_MAGIC || (ver != NV_VERSION_V1 && ver != NV_VERSION) {
            return None;
        }
        let expected_crc = crc32_ieee(&row[..252]);
        let stored_crc = u32::from_le_bytes([row[252], row[253], row[254], row[255]]);
        if expected_crc != stored_crc {
            return None;
        }
        let mut ext_pan_id = [0u8; 8];
        let mut aps_ext_pan_id = [0u8; 8];
        let mut nwk_key = [0u8; 16];
        let mut tc_link_key = [0u8; 16];
        ext_pan_id.copy_from_slice(&row[20..28]);
        aps_ext_pan_id.copy_from_slice(&row[28..36]);
        nwk_key.copy_from_slice(&row[36..52]);
        tc_link_key.copy_from_slice(&row[52..68]);

        let mut devices = [NvDeviceRecord::empty(); NV_MAX_DEVICES];
        let mut device_count = 0u8;
        if ver == NV_VERSION {
            let count = (row[74] as usize).min(NV_MAX_DEVICES);
            let mut pos = 75usize;
            for i in 0..count {
                if pos + 11 > 252 {
                    break;
                }
                let flags = row[pos];
                let short_addr = u16::from_le_bytes([row[pos + 1], row[pos + 2]]);
                let mut ext_addr_le = [0u8; 8];
                ext_addr_le.copy_from_slice(&row[pos + 3..pos + 11]);
                pos += 11;
                let has_unique_link_key = (flags & NV_DEV_FLAG_UNIQUE_KEY) != 0;
                let mut link_key = tc_link_key;
                if has_unique_link_key {
                    if pos + 16 > 252 {
                        break;
                    }
                    link_key.copy_from_slice(&row[pos..pos + 16]);
                    pos += 16;
                }
                devices[i] = NvDeviceRecord {
                    short_addr,
                    ext_addr_le,
                    rx_on_when_idle: (flags & NV_DEV_FLAG_RX_ON) != 0,
                    has_unique_link_key,
                    link_key,
                };
                device_count += 1;
            }
        }

        Some(Self {
            generation: u32::from_le_bytes([row[8], row[9], row[10], row[11]]),
            pan_id: u16::from_le_bytes([row[12], row[13]]),
            short_addr: u16::from_le_bytes([row[14], row[15]]),
            channel: row[16],
            nwk_update_id: row[17],
            key_seq_num: row[18],
            security_mode: row[19],
            ext_pan_id,
            aps_ext_pan_id,
            nwk_key,
            tc_link_key,
            nwk_frame_counter: u32::from_le_bytes([row[68], row[69], row[70], row[71]]),
            next_short_addr: u16::from_le_bytes([row[72], row[73]]),
            device_count,
            devices,
        })
    }

    /// Select the newest valid slot from `nvmem` (`14` rows) and return `(state, slot_index)`.
    pub fn load_latest(slots: &[[u8; NV_ROW_SIZE]; NV_NUM_SLOTS]) -> Option<(Self, usize)> {
        let mut best: Option<(Self, usize)> = None;
        for (idx, row) in slots.iter().enumerate() {
            if let Some(st) = Self::decode(row) {
                match best {
                    None => best = Some((st, idx)),
                    Some((prev, _)) if st.generation > prev.generation => best = Some((st, idx)),
                    _ => {}
                }
            }
        }
        best
    }
}

/// Compile-time 16-entry nibble CRC-32/IEEE table (64 B flash, ~4x faster NV boot scan).
const CRC32_NIBBLE: [u32; 16] = {
    let mut tbl = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 4 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            bit += 1;
        }
        tbl[i] = crc;
        i += 1;
    }
    tbl
};

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc = (crc >> 4) ^ CRC32_NIBBLE[((crc ^ b as u32) & 0x0F) as usize];
        crc = (crc >> 4) ^ CRC32_NIBBLE[((crc ^ (b >> 4) as u32) & 0x0F) as usize];
    }
    !crc
}
