#![no_std]

//! Dual-PAN IEEE 802.15.4 radio arbiter for simultaneous Zigbee 3.0 NCP + Thread RCP
//! on a single AT86RF233 transceiver (Dresden Elektronik ConBee II).
//!
//! Designed for RTIC v2 on SAMR21E18A (Cortex-M0+, 32 KB SRAM):
//! - Zero heap allocation (`no_std`, fixed static pools)
//! - Deterministic O(16) software dual-PAN + SrcMatch filtering inside 192 us AIFS
//! - Automatic Imm-ACK (2003/2006) and secured Enh-ACK (2015) generation
//! - Fair round-robin TX arbitration between Zigbee and Thread

use heapless::Deque;
use ieee802154_mac::{
    build_enh_ack, build_enh_ack_with_key, build_imm_ack, encode_csl_ie,
    encode_thread_link_metrics_ie, Aes128Key, EnhAckSecurity, FrameError, FrameType, FrameVersion,
    MacAddr, MacHeader, BROADCAST_PAN_ID, BROADCAST_SHORT_ADDR, MAX_PSDU_LEN,
};

pub const MIN_CHANNEL: u8 = 11;
pub const MAX_CHANNEL: u8 = 26;
pub const DEFAULT_CHANNEL: u8 = 15;
pub const MAX_SRC_MATCH_SHORT: usize = 16;
pub const MAX_SRC_MATCH_EXT: usize = 16;
pub const TX_QUEUE_CAPACITY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolId {
    Zigbee,
    Thread,
}

impl ProtocolId {
    pub fn other(self) -> Self {
        match self {
            Self::Zigbee => Self::Thread,
            Self::Thread => Self::Zigbee,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxStatus {
    Ok,
    NoAck,
    ChannelAccessFailure,
    InvalidState,
    Aborted,
}

/// Fixed-capacity received 802.15.4 frame (PSDU including 2-byte FCS).
#[derive(Debug, Clone, Copy)]
pub struct RxFrame {
    pub psdu: [u8; MAX_PSDU_LEN],
    pub len: u8,
    pub rssi: i8,
    pub lqi: u8,
    pub channel: u8,
    pub timestamp_us: u64,
    pub ack_sent: bool,
    pub ack_frame_pending: bool,
    pub ack_sec_used: bool,
    pub ack_key_id: u8,
    pub ack_frame_counter: u32,
}

impl RxFrame {
    pub const fn zeroed() -> Self {
        Self {
            psdu: [0u8; MAX_PSDU_LEN],
            len: 0,
            rssi: 0,
            lqi: 0,
            channel: 0,
            timestamp_us: 0,
            ack_sent: false,
            ack_frame_pending: false,
            ack_sec_used: false,
            ack_key_id: 0,
            ack_frame_counter: 0,
        }
    }

    pub const fn empty() -> Self {
        Self {
            psdu: [0u8; MAX_PSDU_LEN],
            len: 0,
            rssi: -94,
            lqi: 0,
            channel: DEFAULT_CHANNEL,
            timestamp_us: 0,
            ack_sent: false,
            ack_frame_pending: false,
            ack_sec_used: false,
            ack_key_id: 0,
            ack_frame_counter: 0,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.psdu[..self.len as usize]
    }
}

/// Outgoing 802.15.4 frame queued for the shared AT86RF233 radio.
#[derive(Debug, Clone, Copy)]
pub struct TxRequest {
    pub owner: ProtocolId,
    pub token: u8,
    pub psdu: [u8; MAX_PSDU_LEN],
    /// Length of PSDU including 2-byte FCS space (AT86RF233 `TX_AUTO_CRC_ON=1` overwrites last 2 bytes).
    pub len: u8,
    pub channel: u8,
    pub csma_enable: bool,
    pub max_csma_backoffs: u8,
    pub max_frame_retries: u8,
    pub ack_requested: bool,
    pub is_header_updated: bool,
    pub is_security_processed: bool,
    /// Optional Thread 1.4 Timed TX schedule (`tx_delay_us > 0` fires at `tx_delay_base_time_us + tx_delay_us`).
    pub tx_delay_us: u32,
    pub tx_delay_base_time_us: u32,
}

impl TxRequest {
    pub fn new(owner: ProtocolId, token: u8, psdu_bytes: &[u8], channel: u8) -> Result<Self, FrameError> {
        if psdu_bytes.len() < 3 || psdu_bytes.len() > MAX_PSDU_LEN {
            return Err(FrameError::TooLong);
        }
        let mut psdu = [0u8; MAX_PSDU_LEN];
        psdu[..psdu_bytes.len()].copy_from_slice(psdu_bytes);
        let ack_requested = MacHeader::parse(psdu_bytes)
            .map(|h| h.fcf.ack_request)
            .unwrap_or(false);
        Ok(Self {
            owner,
            token,
            psdu,
            len: psdu_bytes.len() as u8,
            channel,
            csma_enable: true,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            ack_requested,
            is_header_updated: true,
            is_security_processed: true,
            tx_delay_us: 0,
            tx_delay_base_time_us: 0,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.psdu[..self.len as usize]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TxConfirm {
    pub owner: ProtocolId,
    pub token: u8,
    pub status: TxStatus,
    pub ack_frame_pending: bool,
    pub ack_len: u8,
    pub ack_psdu: [u8; 64],
    pub ack_rssi: i8,
    pub ack_lqi: u8,
}

impl TxConfirm {
    pub const fn zeroed() -> Self {
        Self {
            owner: ProtocolId::Zigbee,
            token: 0,
            status: TxStatus::Ok,
            ack_frame_pending: false,
            ack_len: 0,
            ack_psdu: [0u8; 64],
            ack_rssi: 0,
            ack_lqi: 0,
        }
    }

    pub const fn simple(owner: ProtocolId, token: u8, status: TxStatus) -> Self {
        Self {
            owner,
            token,
            status,
            ack_frame_pending: false,
            ack_len: 0,
            ack_psdu: [0u8; 64],
            ack_rssi: -94,
            ack_lqi: 0,
        }
    }
}

/// Per-protocol IEEE 802.15.4 SrcMatch table for setting Frame Pending in ACKs.
#[derive(Debug, Clone)]
pub struct SrcMatchTable {
    pub enabled: bool,
    short_addrs: [u16; MAX_SRC_MATCH_SHORT],
    short_valid: [bool; MAX_SRC_MATCH_SHORT],
    ext_addrs: [[u8; 8]; MAX_SRC_MATCH_EXT],
    ext_valid: [bool; MAX_SRC_MATCH_EXT],
}

impl Default for SrcMatchTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SrcMatchTable {
    pub const fn new() -> Self {
        Self {
            enabled: false,
            short_addrs: [0; MAX_SRC_MATCH_SHORT],
            short_valid: [false; MAX_SRC_MATCH_SHORT],
            ext_addrs: [[0; 8]; MAX_SRC_MATCH_EXT],
            ext_valid: [false; MAX_SRC_MATCH_EXT],
        }
    }

    pub fn clear_short(&mut self) {
        self.short_valid = [false; MAX_SRC_MATCH_SHORT];
    }

    pub fn clear_ext(&mut self) {
        self.ext_valid = [false; MAX_SRC_MATCH_EXT];
    }

    pub fn add_short(&mut self, addr: u16) -> bool {
        for i in 0..MAX_SRC_MATCH_SHORT {
            if self.short_valid[i] && self.short_addrs[i] == addr {
                return true;
            }
        }
        for i in 0..MAX_SRC_MATCH_SHORT {
            if !self.short_valid[i] {
                self.short_addrs[i] = addr;
                self.short_valid[i] = true;
                return true;
            }
        }
        false
    }

    pub fn remove_short(&mut self, addr: u16) -> bool {
        for i in 0..MAX_SRC_MATCH_SHORT {
            if self.short_valid[i] && self.short_addrs[i] == addr {
                self.short_valid[i] = false;
                return true;
            }
        }
        false
    }

    pub fn add_ext(&mut self, addr_le: [u8; 8]) -> bool {
        for i in 0..MAX_SRC_MATCH_EXT {
            if self.ext_valid[i] && self.ext_addrs[i] == addr_le {
                return true;
            }
        }
        for i in 0..MAX_SRC_MATCH_EXT {
            if !self.ext_valid[i] {
                self.ext_addrs[i] = addr_le;
                self.ext_valid[i] = true;
                return true;
            }
        }
        false
    }

    pub fn remove_ext(&mut self, addr_le: [u8; 8]) -> bool {
        for i in 0..MAX_SRC_MATCH_EXT {
            if self.ext_valid[i] && self.ext_addrs[i] == addr_le {
                self.ext_valid[i] = false;
                return true;
            }
        }
        false
    }

    pub fn has_match(&self, src: MacAddr) -> bool {
        if !self.enabled {
            // Per OpenThread/802.15.4 convention: when SrcMatch filtering is disabled,
            // Thread expects FP=true on Data Request ACKs (Wait: OpenThread actually sets
            // FP=true when SrcMatch is disabled so children don't drop indirect frames!).
            return false;
        }
        match src {
            MacAddr::Short(a) => (0..MAX_SRC_MATCH_SHORT)
                .any(|i| self.short_valid[i] && self.short_addrs[i] == a),
            MacAddr::Extended(e) => (0..MAX_SRC_MATCH_EXT)
                .any(|i| self.ext_valid[i] && self.ext_addrs[i] == e),
            MacAddr::None => false,
        }
    }
}

/// MAC-layer key set for IEEE 802.15.4-2015 Enhanced ACK & TX security (used by Thread RCP).
#[derive(Debug, Clone, Copy)]
pub struct MacKeySet {
    pub key_id_mode: u8,
    pub current_key_id: u8,
    pub prev_key: [u8; 16],
    pub curr_key: [u8; 16],
    pub next_key: [u8; 16],
    /// Cached pre-expanded round keys for `curr_key` (avoids 10-round key schedule inside ISR!).
    pub curr_ek: Aes128Key,
    pub curr_ek_valid: bool,
    pub valid: bool,
}

impl Default for MacKeySet {
    fn default() -> Self {
        Self::empty()
    }
}

impl MacKeySet {
    pub const fn empty() -> Self {
        Self {
            key_id_mode: 0,
            current_key_id: 0,
            prev_key: [0; 16],
            curr_key: [0; 16],
            next_key: [0; 16],
            curr_ek: Aes128Key::zero(),
            curr_ek_valid: false,
            valid: false,
        }
    }

    pub fn refresh_expanded(&mut self) {
        if self.valid {
            self.curr_ek = Aes128Key::new(&self.curr_key);
            self.curr_ek_valid = true;
        } else {
            self.curr_ek_valid = false;
        }
    }

    pub fn key_for_index(&self, key_index: u8) -> Option<&[u8; 16]> {
        if !self.valid {
            return None;
        }
        if key_index == self.current_key_id {
            Some(&self.curr_key)
        } else if key_index == self.current_key_id.wrapping_sub(1)
            || (self.current_key_id == 1 && key_index == 0x7F)
        {
            Some(&self.prev_key)
        } else if key_index == self.current_key_id.wrapping_add(1)
            || (self.current_key_id == 0x7F && key_index == 1)
        {
            Some(&self.next_key)
        } else {
            None
        }
    }
}

/// Thread 1.2/1.4 Coordinated Sampled Listening (CSL) Enh-ACK IE state.
#[derive(Debug, Clone, Copy, Default)]
pub struct CslConfig {
    /// CSL period in 10-symbol (160 us) units; 0 = CSL disabled.
    pub period_ten_sym: u16,
    /// Reference CSL sample timestamp in 32-bit microseconds (TC5 clock).
    pub sample_time_us: u32,
}

impl CslConfig {
    pub const fn disabled() -> Self {
        Self {
            period_ten_sym: 0,
            sample_time_us: 0,
        }
    }

    /// Compute CSL phase (in 10-symbol = 160 us units) from `now_us` until the next CSL sample.
    #[inline]
    pub fn compute_phase(&self, now_us: u32) -> u16 {
        if self.period_ten_sym == 0 {
            return 0;
        }
        let period_us = (self.period_ten_sym as u32) * 160;
        let diff = self.sample_time_us.wrapping_sub(now_us) % period_us;
        ((diff + 159) / 160) as u16
    }
}

pub const MAX_LINK_METRICS: usize = 8;

/// Registered Thread 1.2/1.4 Enh-ACK Link Metrics probe entry for one peer neighbor.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkMetricsEntry {
    pub in_use: bool,
    pub short_addr: u16,
    pub ext_addr_le: [u8; 8],
    pub metrics_flags: u8,
}

impl LinkMetricsEntry {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            short_addr: 0xFFFF,
            ext_addr_le: [0u8; 8],
            metrics_flags: 0,
        }
    }
}

/// Fixed-capacity table of peers requesting Thread Enh-ACK Link Metrics Vendor IEs.
#[derive(Debug, Clone)]
pub struct LinkMetricsTable {
    entries: [LinkMetricsEntry; MAX_LINK_METRICS],
}

impl LinkMetricsTable {
    pub const fn new_zeroed() -> Self {
        Self {
            entries: [LinkMetricsEntry {
                in_use: false,
                short_addr: 0,
                ext_addr_le: [0u8; 8],
                metrics_flags: 0,
            }; MAX_LINK_METRICS],
        }
    }

    pub const fn new() -> Self {
        Self {
            entries: [LinkMetricsEntry::empty(); MAX_LINK_METRICS],
        }
    }

    pub fn clear(&mut self) {
        self.entries = [LinkMetricsEntry::empty(); MAX_LINK_METRICS];
    }

    pub fn configure(&mut self, short_addr: u16, ext_addr_le: [u8; 8], metrics_flags: u8) -> bool {
        if metrics_flags == 0 {
            for e in self.entries.iter_mut() {
                if e.in_use && (e.short_addr == short_addr || e.ext_addr_le == ext_addr_le) {
                    e.in_use = false;
                }
            }
            return true;
        }
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.in_use && (e.short_addr == short_addr || e.ext_addr_le == ext_addr_le))
        {
            e.short_addr = short_addr;
            e.ext_addr_le = ext_addr_le;
            e.metrics_flags = metrics_flags;
            return true;
        }
        if let Some(e) = self.entries.iter_mut().find(|e| !e.in_use) {
            *e = LinkMetricsEntry {
                in_use: true,
                short_addr,
                ext_addr_le,
                metrics_flags,
            };
            return true;
        }
        false
    }

    #[inline]
    pub fn flags_for(&self, src: MacAddr) -> u8 {
        match src {
            MacAddr::Short(s) => self
                .entries
                .iter()
                .find(|e| e.in_use && e.short_addr == s)
                .map(|e| e.metrics_flags)
                .unwrap_or(0),
            MacAddr::Extended(ext) => self
                .entries
                .iter()
                .find(|e| e.in_use && e.ext_addr_le == ext)
                .map(|e| e.metrics_flags)
                .unwrap_or(0),
            MacAddr::None => 0,
        }
    }
}

/// Radio identity and state for one protocol PAN.
#[derive(Debug, Clone)]
pub struct PanConfig {
    pub enabled: bool,
    pub promiscuous: bool,
    pub pan_id: u16,
    pub short_addr: u16,
    /// Extended address in little-endian wire order.
    pub ext_addr_le: [u8; 8],
    pub requested_channel: u8,
    pub src_match: SrcMatchTable,
    pub mac_keys: MacKeySet,
    pub mac_frame_counter: u32,
    pub csl: CslConfig,
    pub link_metrics: LinkMetricsTable,
}

impl PanConfig {
    pub const fn new_zeroed() -> Self {
        Self {
            enabled: false,
            promiscuous: false,
            pan_id: 0,
            short_addr: 0,
            ext_addr_le: [0; 8],
            requested_channel: 0,
            src_match: SrcMatchTable::new(),
            mac_keys: MacKeySet::empty(),
            mac_frame_counter: 0,
            csl: CslConfig::disabled(),
            link_metrics: LinkMetricsTable::new_zeroed(),
        }
    }

    pub const fn new(ext_addr_le: [u8; 8]) -> Self {
        Self {
            enabled: false,
            promiscuous: false,
            pan_id: BROADCAST_PAN_ID,
            short_addr: 0xFFFE,
            ext_addr_le,
            requested_channel: DEFAULT_CHANNEL,
            src_match: SrcMatchTable::new(),
            mac_keys: MacKeySet::empty(),
            mac_frame_counter: 0,
            csl: CslConfig::disabled(),
            link_metrics: LinkMetricsTable::new(),
        }
    }

    /// Evaluate whether `hdr` matches this PAN, and whether it is a unicast match requiring ACK.
    pub fn matches_rx(&self, hdr: &MacHeader) -> (bool, bool) {
        if !self.enabled {
            return (false, false);
        }
        if self.promiscuous {
            return (true, false);
        }

        // Ignore ACKs in normal RX delivery (ACKs are matched against active TX).
        if hdr.fcf.frame_type == FrameType::Ack {
            return (false, false);
        }

        // Beacons are delivered if PAN matches or is broadcast (or our PAN is unconfigured).
        if hdr.fcf.frame_type == FrameType::Beacon {
            let pan_ok = match hdr.src_pan.or(hdr.dest_pan) {
                Some(p) => p == self.pan_id || p == BROADCAST_PAN_ID || self.pan_id == BROADCAST_PAN_ID,
                None => true,
            };
            return (pan_ok, false);
        }

        // PAN ID check for Data / Command frames.
        let pan_matches = match hdr.dest_pan {
            Some(p) => p == self.pan_id || p == BROADCAST_PAN_ID,
            None => hdr.fcf.version == FrameVersion::Ieee2015,
        };
        if !pan_matches {
            return (false, false);
        }

        match hdr.dest_addr {
            MacAddr::Short(a) => {
                if a == BROADCAST_SHORT_ADDR {
                    (true, false)
                } else if a == self.short_addr && self.short_addr != 0xFFFE {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            MacAddr::Extended(ext) => {
                if ext == self.ext_addr_le {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            MacAddr::None => {
                // Coordinator-addressed frame (e.g., Data Request with dest_addr_mode=0)
                // when dest_pan matches our PAN and we are coordinator (short_addr == 0x0000).
                if hdr.dest_pan == Some(self.pan_id) && self.short_addr == 0x0000 {
                    (true, true)
                } else {
                    (false, false)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDecision {
    pub deliver_zigbee: bool,
    pub deliver_thread: bool,
    pub ack_owner: Option<ProtocolId>,
    pub ack_frame_pending: bool,
    pub ack_len: usize,
    pub ack_psdu: [u8; 64],
    pub ack_sec_used: bool,
    pub ack_key_id: u8,
    pub ack_frame_counter: u32,
}

impl RxDecision {
    pub const fn drop_frame() -> Self {
        Self {
            deliver_zigbee: false,
            deliver_thread: false,
            ack_owner: None,
            ack_frame_pending: false,
            ack_len: 0,
            ack_psdu: [0u8; 64],
            ack_sec_used: false,
            ack_key_id: 0,
            ack_frame_counter: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadioStats {
    pub rx_total: u32,
    pub rx_zigbee: u32,
    pub rx_thread: u32,
    pub rx_dropped: u32,
    pub ack_imm_sent: u32,
    pub ack_enh_sent: u32,
    pub tx_zigbee: u32,
    pub tx_thread: u32,
    pub channel_conflicts: u32,
    pub tdm_switches: u32,
}

/// Default dwell window (20 ms) when Zigbee and Thread are configured on different channels.
pub const TDM_DWELL_US: u64 = 20_000;

/// The Zigbee NCP needs only its own PAN settings and a transmit sink.
pub trait ZigbeeRadio {
    fn zigbee_mut(&mut self) -> &mut PanConfig;
    fn set_zigbee_channel(&mut self, channel: u8) -> bool;
    fn enqueue_zigbee(&mut self, req: TxRequest) -> Result<(), TxRequest>;
}

/// Private-to-Zigbee staging, with no Thread PAN, queue, or TDM/radio state.
pub struct ZigbeeStage {
    pub pan: PanConfig,
    tx: Deque<TxRequest, TX_QUEUE_CAPACITY>,
    pub tx_drops: u32,
    pub tx_high_water: u8,
}

impl ZigbeeStage {
    pub const fn new_zeroed() -> Self {
        Self { pan: PanConfig::new_zeroed(), tx: Deque::new(), tx_drops: 0, tx_high_water: 0 }
    }

    pub fn pop_tx(&mut self) -> Option<TxRequest> {
        self.tx.pop_front()
    }
}

impl ZigbeeRadio for ZigbeeStage {
    fn zigbee_mut(&mut self) -> &mut PanConfig { &mut self.pan }

    fn set_zigbee_channel(&mut self, channel: u8) -> bool {
        if !(MIN_CHANNEL..=MAX_CHANNEL).contains(&channel) { return false; }
        self.pan.requested_channel = channel;
        true
    }

    fn enqueue_zigbee(&mut self, req: TxRequest) -> Result<(), TxRequest> {
        debug_assert_eq!(req.owner, ProtocolId::Zigbee);
        let result = self.tx.push_back(req);
        if result.is_err() { self.tx_drops = self.tx_drops.wrapping_add(1); }
        self.tx_high_water = self.tx_high_water.max(self.tx.len() as u8);
        result
    }
}

/// Shared dual-PAN radio arbiter state machine.
pub struct DualRadioArbiter {
    pub zigbee: PanConfig,
    pub thread: PanConfig,
    pub active_channel: u8,
    pub tx_power_dbm: i8,
    pub cca_threshold_dbm: i8,
    zigbee_tx_q: Deque<TxRequest, TX_QUEUE_CAPACITY>,
    thread_tx_q: Deque<TxRequest, TX_QUEUE_CAPACITY>,
    last_tx_owner: ProtocolId,
    tdm_owner: ProtocolId,
    tdm_last_switch_us: u64,
    pub stats: RadioStats,
}

impl ZigbeeRadio for DualRadioArbiter {
    fn zigbee_mut(&mut self) -> &mut PanConfig { &mut self.zigbee }
    fn set_zigbee_channel(&mut self, channel: u8) -> bool { self.set_channel(ProtocolId::Zigbee, channel) }
    fn enqueue_zigbee(&mut self, req: TxRequest) -> Result<(), TxRequest> { self.enqueue_tx(req) }
}

impl DualRadioArbiter {
    pub const fn new_const() -> Self {
        Self {
            zigbee: PanConfig::new([0; 8]),
            thread: PanConfig::new([0; 8]),
            active_channel: DEFAULT_CHANNEL,
            tx_power_dbm: 10,
            cca_threshold_dbm: -75,
            zigbee_tx_q: Deque::new(),
            thread_tx_q: Deque::new(),
            last_tx_owner: ProtocolId::Thread,
            tdm_owner: ProtocolId::Thread,
            tdm_last_switch_us: 0,
            stats: RadioStats {
                rx_total: 0,
                rx_zigbee: 0,
                rx_thread: 0,
                rx_dropped: 0,
                ack_imm_sent: 0,
                ack_enh_sent: 0,
                tx_zigbee: 0,
                tx_thread: 0,
                channel_conflicts: 0,
                tdm_switches: 0,
            },
        }
    }

    /// Zero-byte constructor so firmware statics live in `.bss` (0 B flash/GCF cost).
    /// Call `set_factory_eui64()` at boot before use.
    pub const fn new_zeroed() -> Self {
        Self {
            zigbee: PanConfig::new_zeroed(),
            thread: PanConfig::new_zeroed(),
            active_channel: 0,
            tx_power_dbm: 0,
            cca_threshold_dbm: 0,
            zigbee_tx_q: Deque::new(),
            thread_tx_q: Deque::new(),
            last_tx_owner: ProtocolId::Zigbee,
            tdm_owner: ProtocolId::Zigbee,
            tdm_last_switch_us: 0,
            stats: RadioStats {
                rx_total: 0,
                rx_zigbee: 0,
                rx_thread: 0,
                rx_dropped: 0,
                ack_imm_sent: 0,
                ack_enh_sent: 0,
                tx_zigbee: 0,
                tx_thread: 0,
                channel_conflicts: 0,
                tdm_switches: 0,
            },
        }
    }

    pub fn set_factory_eui64(&mut self, factory_eui64_le: [u8; 8]) {
        let mut thread_eui = factory_eui64_le;
        thread_eui[7] ^= 0x02;
        if self.active_channel == 0 {
            self.active_channel = DEFAULT_CHANNEL;
            self.tx_power_dbm = 10;
            self.cca_threshold_dbm = -75;
            self.zigbee.pan_id = BROADCAST_PAN_ID;
            self.zigbee.short_addr = 0xFFFE;
            self.zigbee.requested_channel = DEFAULT_CHANNEL;
            self.thread.pan_id = BROADCAST_PAN_ID;
            self.thread.short_addr = 0xFFFE;
            self.thread.requested_channel = DEFAULT_CHANNEL;
        }
        self.zigbee.ext_addr_le = factory_eui64_le;
        self.thread.ext_addr_le = thread_eui;
    }

    pub fn new(factory_eui64_le: [u8; 8]) -> Self {
        let mut s = Self::new_const();
        s.set_factory_eui64(factory_eui64_le);
        s
    }

    pub fn pan(&self, proto: ProtocolId) -> &PanConfig {
        match proto {
            ProtocolId::Zigbee => &self.zigbee,
            ProtocolId::Thread => &self.thread,
        }
    }

    pub fn pan_mut(&mut self, proto: ProtocolId) -> &mut PanConfig {
        match proto {
            ProtocolId::Zigbee => &mut self.zigbee,
            ProtocolId::Thread => &mut self.thread,
        }
    }

    /// Request a channel for `proto`.
    /// Updates `active_channel` and records a conflict counter if the other enabled protocol
    /// requested a different channel (v0.1 operates concurrently on a single shared channel).
    pub fn set_channel(&mut self, proto: ProtocolId, channel: u8) -> bool {
        if !(MIN_CHANNEL..=MAX_CHANNEL).contains(&channel) {
            return false;
        }
        self.pan_mut(proto).requested_channel = channel;
        let other = self.pan(proto.other());
        if other.enabled && other.requested_channel != channel {
            self.stats.channel_conflicts = self.stats.channel_conflicts.wrapping_add(1);
        }
        self.active_channel = channel;
        true
    }

    pub fn has_channel_conflict(&self) -> bool {
        self.zigbee.enabled
            && self.thread.enabled
            && self.zigbee.requested_channel != self.thread.requested_channel
    }

    /// Adaptive dual-channel Time-Division Multiplexing (TDM) fallback:
    /// - When both protocols share a channel (recommended), this is a zero-cost no-op (`None`).
    /// - When both protocols are enabled on *different* channels, alternates `active_channel`
    ///   every `TDM_DWELL_US` (20 ms) while biasing toward the protocol with pending TX.
    pub fn tdm_tick(&mut self, now_us: u64) -> Option<u8> {
        if !self.has_channel_conflict() {
            return None;
        }
        if now_us.wrapping_sub(self.tdm_last_switch_us) < TDM_DWELL_US {
            return None;
        }
        self.tdm_last_switch_us = now_us;
        self.tdm_owner = self.tdm_owner.other();
        let next_ch = self.pan(self.tdm_owner).requested_channel;
        if next_ch != self.active_channel {
            self.active_channel = next_ch;
            self.stats.tdm_switches = self.stats.tdm_switches.wrapping_add(1);
            return Some(next_ch);
        }
        None
    }

    pub fn is_radio_needed(&self) -> bool {
        self.zigbee.enabled || self.thread.enabled
    }

    /// Zero-copy in-place RX header filter & ACK synthesizer (no 88 B return copy or 64 B zero-fill!).
    /// Calls `process_rx_header_into_at` with `now_us = 0` when CSL phase timing is unused.
    pub fn process_rx_header_into(&mut self, psdu: &[u8], decision: &mut RxDecision) {
        self.process_rx_header_into_at(psdu, 0, decision);
    }

    /// Zero-copy in-place RX header filter & ACK synthesizer with 1 us `now_us` timestamp for
    /// Thread 1.2/1.4 CSL Header IE phase injection in secured Enh-ACKs.
    pub fn process_rx_header_into_at(
        &mut self,
        psdu: &[u8],
        now_us: u32,
        decision: &mut RxDecision,
    ) {
        self.process_rx_header_into_at_rf(psdu, now_us, 0, -94, decision);
    }

    /// Zero-copy in-place RX header filter & ACK synthesizer with 1 us timestamp and RF metrics
    /// (`rx_lqi`, `rx_rssi_dbm`) for CSL + Thread 1.4 Enh-ACK Link Metrics Vendor IE injection.
    pub fn process_rx_header_into_at_rf(
        &mut self,
        psdu: &[u8],
        now_us: u32,
        rx_lqi: u8,
        rx_rssi_dbm: i8,
        decision: &mut RxDecision,
    ) {
        decision.deliver_zigbee = false;
        decision.deliver_thread = false;
        decision.ack_owner = None;
        decision.ack_frame_pending = false;
        decision.ack_len = 0;
        decision.ack_sec_used = false;
        decision.ack_key_id = 0;
        decision.ack_frame_counter = 0;

        self.stats.rx_total = self.stats.rx_total.wrapping_add(1);
        let hdr = match MacHeader::parse(psdu) {
            Ok(h) => h,
            Err(_) => {
                self.stats.rx_dropped = self.stats.rx_dropped.wrapping_add(1);
                return;
            }
        };

        let (zb_match, zb_unicast) = self.zigbee.matches_rx(&hdr);
        let (th_match, th_unicast) = self.thread.matches_rx(&hdr);

        if !zb_match && !th_match {
            self.stats.rx_dropped = self.stats.rx_dropped.wrapping_add(1);
            return;
        }

        if zb_match {
            self.stats.rx_zigbee = self.stats.rx_zigbee.wrapping_add(1);
        }
        if th_match {
            self.stats.rx_thread = self.stats.rx_thread.wrapping_add(1);
        }

        let ack_owner = if hdr.fcf.ack_request {
            if th_unicast && !zb_unicast {
                Some(ProtocolId::Thread)
            } else if zb_unicast && !th_unicast {
                Some(ProtocolId::Zigbee)
            } else if th_unicast && zb_unicast {
                if hdr.fcf.version == FrameVersion::Ieee2015 {
                    Some(ProtocolId::Thread)
                } else {
                    Some(ProtocolId::Zigbee)
                }
            } else {
                None
            }
        } else {
            None
        };

        decision.deliver_zigbee = zb_match;
        decision.deliver_thread = th_match;
        decision.ack_owner = ack_owner;

        if let Some(owner) = ack_owner {
            let pan = self.pan_mut(owner);
            let is_data_req = hdr.fcf.frame_type == FrameType::Command
                && psdu.get(hdr.header_len).copied() == Some(0x04);
            let fp = if pan.src_match.enabled {
                pan.src_match.has_match(hdr.src_addr)
            } else {
                owner == ProtocolId::Thread && is_data_req
            };
            decision.ack_frame_pending = fp;

            if hdr.requires_enh_ack() {
                let mut ie_buf = [0u8; 16];
                let mut ie_len = 0usize;
                if pan.csl.period_ten_sym > 0 {
                    let phase = pan.csl.compute_phase(now_us);
                    ie_buf[..6].copy_from_slice(&encode_csl_ie(phase, pan.csl.period_ten_sym));
                    ie_len = 6;
                }
                let lm_flags = pan.link_metrics.flags_for(hdr.src_addr);
                if lm_flags != 0 {
                    ie_len += encode_thread_link_metrics_ie(
                        lm_flags,
                        rx_lqi,
                        rx_rssi_dbm,
                        &mut ie_buf[ie_len..],
                    );
                }
                let header_ies = &ie_buf[..ie_len];
                if let Some(aux) = hdr.aux_sec {
                    if aux.key_id_mode == 1 {
                        if aux.key_index == pan.mac_keys.current_key_id && pan.mac_keys.curr_ek_valid
                        {
                            let fc = pan.mac_frame_counter;
                            pan.mac_frame_counter = fc.wrapping_add(1);
                            if let Ok(len) = build_enh_ack_with_key(
                                &hdr,
                                fp,
                                header_ies,
                                Some((
                                    &pan.mac_keys.curr_ek,
                                    pan.ext_addr_le,
                                    fc,
                                    aux.key_index,
                                    aux.sec_level,
                                )),
                                &mut decision.ack_psdu,
                            ) {
                                decision.ack_len = len;
                                decision.ack_sec_used = true;
                                decision.ack_key_id = aux.key_index;
                                decision.ack_frame_counter = fc;
                                self.stats.ack_enh_sent = self.stats.ack_enh_sent.wrapping_add(1);
                            }
                            return;
                        } else if let Some(key) = pan.mac_keys.key_for_index(aux.key_index) {
                            let fc = pan.mac_frame_counter;
                            pan.mac_frame_counter = fc.wrapping_add(1);
                            let sec = EnhAckSecurity {
                                key,
                                local_ext_addr_le: pan.ext_addr_le,
                                frame_counter: fc,
                                key_index: aux.key_index,
                                sec_level: aux.sec_level,
                            };
                            if let Ok(len) = build_enh_ack(
                                &hdr,
                                fp,
                                header_ies,
                                Some(sec),
                                &mut decision.ack_psdu,
                            ) {
                                decision.ack_len = len;
                                decision.ack_sec_used = true;
                                decision.ack_key_id = aux.key_index;
                                decision.ack_frame_counter = fc;
                                self.stats.ack_enh_sent = self.stats.ack_enh_sent.wrapping_add(1);
                            }
                            return;
                        }
                    }
                }
                if let Ok(len) = build_enh_ack(&hdr, fp, header_ies, None, &mut decision.ack_psdu) {
                    decision.ack_len = len;
                    self.stats.ack_enh_sent = self.stats.ack_enh_sent.wrapping_add(1);
                }
            } else if let Some(seq) = hdr.seq {
                if let Ok(len) = build_imm_ack(seq, fp, &mut decision.ack_psdu) {
                    decision.ack_len = len;
                    self.stats.ack_imm_sent = self.stats.ack_imm_sent.wrapping_add(1);
                }
            }
        }
    }

    /// Filter an incoming PSDU (without or with trailing 2-byte FCS) and, if required,
    /// synthesize the Imm-ACK or Enh-ACK ready to transmit within 192 us AIFS.
    pub fn process_rx_header(&mut self, psdu: &[u8]) -> RxDecision {
        let mut decision = RxDecision::drop_frame();
        self.process_rx_header_into(psdu, &mut decision);
        decision
    }

    /// Enqueue a TX frame from either Zigbee or Thread.
    pub fn enqueue_tx(&mut self, req: TxRequest) -> Result<(), TxRequest> {
        match req.owner {
            ProtocolId::Zigbee => self.zigbee_tx_q.push_back(req),
            ProtocolId::Thread => self.thread_tx_q.push_back(req),
        }
    }

    /// Pop the next queued Zigbee TX frame (used by firmware staging to run Zigbee crypto unlocked).
    pub fn pop_zigbee_tx(&mut self) -> Option<TxRequest> {
        self.zigbee_tx_q.pop_front()
    }

    /// Clear all queued outgoing frames for `proto` (e.g., on Spinel `CMD_RESET`).
    pub fn clear_tx_queue(&mut self, proto: ProtocolId) {
        match proto {
            ProtocolId::Zigbee => self.zigbee_tx_q.clear(),
            ProtocolId::Thread => self.thread_tx_q.clear(),
        }
    }

    /// Fair round-robin dequeue of the next TX frame to hand to the AT86RF233 driver.
    pub fn dequeue_next_tx(&mut self) -> Option<TxRequest> {
        let first = self.last_tx_owner.other();
        let picked = match first {
            ProtocolId::Zigbee => self
                .zigbee_tx_q
                .pop_front()
                .or_else(|| self.thread_tx_q.pop_front()),
            ProtocolId::Thread => self
                .thread_tx_q
                .pop_front()
                .or_else(|| self.zigbee_tx_q.pop_front()),
        };
        if let Some(ref req) = picked {
            self.last_tx_owner = req.owner;
            match req.owner {
                ProtocolId::Zigbee => {
                    self.stats.tx_zigbee = self.stats.tx_zigbee.wrapping_add(1);
                }
                ProtocolId::Thread => {
                    self.stats.tx_thread = self.stats.tx_thread.wrapping_add(1);
                }
            }
        }
        picked
    }

    pub fn pending_tx_count(&self) -> usize {
        self.zigbee_tx_q.len() + self.thread_tx_q.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ieee802154_mac::{AuxSecurityHeader, Fcf, FCS_LEN};

    fn make_data_frame(
        pan: u16,
        dst: MacAddr,
        src: MacAddr,
        seq: u8,
        version: FrameVersion,
        ack_req: bool,
        aux_sec: Option<AuxSecurityHeader>,
    ) -> ([u8; 64], usize) {
        let hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Data,
                security_enabled: aux_sec.is_some(),
                frame_pending: false,
                ack_request: ack_req,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: dst.mode_bits(),
                version,
                src_addr_mode: src.mode_bits(),
            },
            seq: Some(seq),
            dest_pan: Some(pan),
            dest_addr: dst,
            src_pan: Some(pan),
            src_addr: src,
            aux_sec,
            header_len: 0,
        };
        let mut buf = [0u8; 64];
        let n = hdr.write(&mut buf).unwrap();
        buf[n] = 0xAA;
        buf[n + 1] = 0xBB;
        (buf, n + 2 + FCS_LEN)
    }

    #[test]
    fn dual_pan_routes_and_acks_zigbee_and_thread_independently() {
        let mut arb = DualRadioArbiter::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

        // Configure Zigbee coordinator on PAN 0x1A62, short 0x0000, Ch 15
        arb.zigbee.enabled = true;
        arb.zigbee.pan_id = 0x1A62;
        arb.zigbee.short_addr = 0x0000;
        arb.zigbee.src_match.enabled = true;
        assert!(arb.zigbee.src_match.add_short(0x4242));
        assert!(arb.set_channel(ProtocolId::Zigbee, 15));

        // Configure Thread RCP on PAN 0xABCD, short 0x1000, Ch 15
        arb.thread.enabled = true;
        arb.thread.pan_id = 0xABCD;
        arb.thread.short_addr = 0x1000;
        arb.thread.src_match.enabled = true;
        arb.thread.mac_keys = MacKeySet {
            key_id_mode: 1,
            current_key_id: 2,
            prev_key: [0x10; 16],
            curr_key: [0x22; 16],
            next_key: [0x33; 16],
            valid: true,
            ..MacKeySet::empty()
        };
        arb.thread.mac_keys.refresh_expanded();
        arb.thread.mac_frame_counter = 500;
        assert!(arb.set_channel(ProtocolId::Thread, 15));
        assert!(!arb.has_channel_conflict());

        // 1) Zigbee unicast from sleepy child 0x4242 -> routed ONLY to Zigbee, Imm-ACK with FP=true
        let (zb_frame, zb_len) = make_data_frame(
            0x1A62,
            MacAddr::Short(0x0000),
            MacAddr::Short(0x4242),
            0x19,
            FrameVersion::Ieee2003,
            true,
            None,
        );
        let dec = arb.process_rx_header(&zb_frame[..zb_len]);
        assert!(dec.deliver_zigbee);
        assert!(!dec.deliver_thread);
        assert_eq!(dec.ack_owner, Some(ProtocolId::Zigbee));
        assert!(dec.ack_frame_pending);
        assert_eq!(dec.ack_len, 5);
        assert_eq!(dec.ack_psdu[2], 0x19);

        // 2) Thread 2015 secured unicast -> routed ONLY to Thread, secured Enh-ACK with counter 500
        let (th_frame, th_len) = make_data_frame(
            0xABCD,
            MacAddr::Short(0x1000),
            MacAddr::Short(0x1005),
            0x88,
            FrameVersion::Ieee2015,
            true,
            Some(AuxSecurityHeader {
                sec_level: 5,
                key_id_mode: 1,
                frame_counter_suppression: false,
                frame_counter: 17,
                key_source: [0; 8],
                key_source_len: 0,
                key_index: 2,
                encoded_len: 6,
            }),
        );
        let dec2 = arb.process_rx_header(&th_frame[..th_len]);
        assert!(!dec2.deliver_zigbee);
        assert!(dec2.deliver_thread);
        assert_eq!(dec2.ack_owner, Some(ProtocolId::Thread));
        assert!(!dec2.ack_frame_pending);
        assert!(dec2.ack_sec_used);
        assert_eq!(dec2.ack_key_id, 2);
        assert_eq!(dec2.ack_frame_counter, 500);
        assert_eq!(arb.thread.mac_frame_counter, 501);
        assert!(dec2.ack_len > 5);

        // 3) Broadcast frame on broadcast PAN -> delivered to both, no ACK
        let (bc_frame, bc_len) = make_data_frame(
            BROADCAST_PAN_ID,
            MacAddr::Short(BROADCAST_SHORT_ADDR),
            MacAddr::Short(0x9999),
            0x01,
            FrameVersion::Ieee2006,
            false,
            None,
        );
        let dec3 = arb.process_rx_header(&bc_frame[..bc_len]);
        assert!(dec3.deliver_zigbee);
        assert!(dec3.deliver_thread);
        assert_eq!(dec3.ack_owner, None);
        assert_eq!(dec3.ack_len, 0);

        // 4) Unrelated PAN -> dropped
        let (other_frame, other_len) = make_data_frame(
            0x9999,
            MacAddr::Short(0x0000),
            MacAddr::Short(0x1111),
            0x02,
            FrameVersion::Ieee2006,
            true,
            None,
        );
        let dec4 = arb.process_rx_header(&other_frame[..other_len]);
        assert!(!dec4.deliver_zigbee);
        assert!(!dec4.deliver_thread);
        assert_eq!(arb.stats.rx_dropped, 1);
    }

    #[test]
    fn round_robin_tx_fairness() {
        let mut arb = DualRadioArbiter::new([0; 8]);
        let dummy = [0x01, 0x88, 0x01, 0x62, 0x1A, 0xFF, 0xFF, 0x00, 0x00];
        arb.enqueue_tx(TxRequest::new(ProtocolId::Zigbee, 1, &dummy, 15).unwrap()).unwrap();
        arb.enqueue_tx(TxRequest::new(ProtocolId::Zigbee, 2, &dummy, 15).unwrap()).unwrap();
        arb.enqueue_tx(TxRequest::new(ProtocolId::Thread, 10, &dummy, 15).unwrap()).unwrap();
        arb.enqueue_tx(TxRequest::new(ProtocolId::Thread, 11, &dummy, 15).unwrap()).unwrap();

        let order: [ProtocolId; 4] = [
            arb.dequeue_next_tx().unwrap().owner,
            arb.dequeue_next_tx().unwrap().owner,
            arb.dequeue_next_tx().unwrap().owner,
            arb.dequeue_next_tx().unwrap().owner,
        ];
        assert_eq!(
            order,
            [
                ProtocolId::Zigbee,
                ProtocolId::Thread,
                ProtocolId::Zigbee,
                ProtocolId::Thread,
            ]
        );
        assert!(arb.dequeue_next_tx().is_none());
    }

    #[test]
    fn adaptive_tdm_noop_on_shared_channel_and_hops_on_conflict() {
        let mut arb = DualRadioArbiter::new([1, 2, 3, 4, 5, 6, 7, 8]);
        arb.zigbee.enabled = true;
        arb.thread.enabled = true;
        assert!(arb.set_channel(ProtocolId::Zigbee, 15));
        assert!(arb.set_channel(ProtocolId::Thread, 15));
        assert!(!arb.has_channel_conflict());
        // Shared channel -> zero switching overhead
        assert_eq!(arb.tdm_tick(100_000), None);
        assert_eq!(arb.stats.tdm_switches, 0);

        // Mismatched channels (e.g. Zigbee Ch 11, Thread Ch 25) -> alternates every 20 ms
        assert!(arb.set_channel(ProtocolId::Zigbee, 11));
        assert!(arb.set_channel(ProtocolId::Thread, 25));
        assert!(arb.has_channel_conflict());
        assert_eq!(arb.active_channel, 25);
        assert_eq!(arb.tdm_tick(10_000), None); // < 20 ms
        assert_eq!(arb.tdm_tick(25_000), Some(11));
        assert_eq!(arb.active_channel, 11);
        assert_eq!(arb.tdm_tick(45_000), Some(25));
        assert_eq!(arb.active_channel, 25);
        assert_eq!(arb.stats.tdm_switches, 2);
    }

    #[test]
    fn csl_header_ie_injected_in_thread_enh_ack() {
        let mut arb = DualRadioArbiter::new([0x10; 8]);
        arb.thread.enabled = true;
        arb.thread.pan_id = 0xABCD;
        arb.thread.short_addr = 0x1000;
        arb.thread.mac_keys = MacKeySet {
            key_id_mode: 1,
            current_key_id: 3,
            curr_key: [0x55; 16],
            valid: true,
            ..MacKeySet::empty()
        };
        arb.thread.mac_keys.refresh_expanded();
        arb.thread.csl = CslConfig {
            period_ten_sym: 3125, // 500 ms
            sample_time_us: 1_000_000,
        };
        let (frame, len) = make_data_frame(
            0xABCD,
            MacAddr::Short(0x1000),
            MacAddr::Short(0x2000),
            0x44,
            FrameVersion::Ieee2015,
            true,
            Some(ieee802154_mac::AuxSecurityHeader {
                sec_level: 5,
                key_id_mode: 1,
                frame_counter_suppression: false,
                frame_counter: 10,
                key_source: [0; 8],
                key_source_len: 0,
                key_index: 3,
                encoded_len: 6,
            }),
        );
        let mut dec = RxDecision::drop_frame();
        arb.process_rx_header_into_at(&frame[..len], 998_400, &mut dec);
        assert!(dec.deliver_thread);
        assert!(dec.ack_sec_used);
        let ack_hdr = MacHeader::parse(&dec.ack_psdu[..dec.ack_len]).unwrap();
        assert!(ack_hdr.fcf.ie_present);
        // Header IE right after MAC header + aux sec: [0x04, 0x0D, phase=10, period=3125]
        let ie = &dec.ack_psdu[ack_hdr.header_len..ack_hdr.header_len + 6];
        assert_eq!(&ie[0..2], &[0x04, 0x0D]);
        assert_eq!(u16::from_le_bytes([ie[2], ie[3]]), 10); // (1_000_000 - 998_400) / 160 = 10
        assert_eq!(u16::from_le_bytes([ie[4], ie[5]]), 3125);

        // Thread 1.4 Enh-ACK Link Metrics Vendor IE (OUI 9B:B8:EA, subtype 0x00, LQI + RSSI)
        arb.thread.csl = CslConfig::disabled();
        assert!(arb.thread.link_metrics.configure(
            0x2000,
            [0x22; 8],
            ieee802154_mac::LINK_METRIC_LQI | ieee802154_mac::LINK_METRIC_RSSI
        ));
        arb.process_rx_header_into_at_rf(&frame[..len], 0, 212, -65, &mut dec);
        let ack2 = MacHeader::parse(&dec.ack_psdu[..dec.ack_len]).unwrap();
        assert!(ack2.fcf.ie_present);
        let vie = &dec.ack_psdu[ack2.header_len..ack2.header_len + 8];
        assert_eq!(&vie[0..6], &[0x06, 0x00, 0x9B, 0xB8, 0xEA, 0x00]); // len=6, id=0, Thread OUI, sub=0
        assert_eq!(vie[6], 212); // LQI
        assert_eq!(vie[7], ((65 * 255) / 130) as u8); // RSSI = -65 dBm
    }
}
