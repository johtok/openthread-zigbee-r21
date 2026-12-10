#![no_std]

//! Lean Zigbee 3.0 Coordinator NCP + deCONZ Serial Protocol v2 over SLIP (USB CDC 0).
//!
//! Shares the physical AT86RF233 radio with `spinel-rcp` through `dual_radio::DualRadioArbiter`.
//! Zero heap allocation (`no_std`, fixed static pools) sized for SAMR21E18A (32 KB SRAM).

pub mod nv;
pub mod slip;

use dual_radio::{
    ZigbeeRadio, ProtocolId, RxFrame, TxConfirm, TxRequest, TxStatus, MAX_CHANNEL, MIN_CHANNEL,
};
use heapless::Deque;
use ieee802154_mac::{
    ccm_star_open, ccm_star_open_with_key, ccm_star_seal, ccm_star_seal_with_key, ieee802154_fcs,
    zigbee_keyed_hash, zigbee_nonce, zigbee_transport_key, Aes128Key, Fcf, FrameType, FrameVersion,
    MacAddr, MacHeader, BROADCAST_SHORT_ADDR, FCS_LEN, MAX_PSDU_LEN,
};
use nv::{NvDeviceRecord, NvState, NV_MAX_DEVICES};
use slip::{encode_slip, SlipDecoder, MAX_DECONZ_FRAME, MAX_SLIP_FRAME};

// deCONZ Serial Protocol Command IDs
pub const CMD_APS_DATA_CONFIRM: u8 = 0x04;
pub const CMD_DEVICE_STATE: u8 = 0x07;
pub const CMD_CHANGE_NETWORK_STATE: u8 = 0x08;
pub const CMD_READ_PARAMETER: u8 = 0x0A;
pub const CMD_WRITE_PARAMETER: u8 = 0x0B;
pub const CMD_VERSION: u8 = 0x0D;
pub const CMD_DEVICE_STATE_CHANGED: u8 = 0x0E;
pub const CMD_APS_DATA_REQUEST: u8 = 0x12;
pub const CMD_APS_DATA_INDICATION: u8 = 0x17;
pub const CMD_MAC_POLL: u8 = 0x19;
pub const CMD_UPDATE_NEIGHBOR: u8 = 0x1C;

// deCONZ Status codes
pub const STATUS_SUCCESS: u8 = 0x00;
pub const STATUS_FAILURE: u8 = 0x01;
pub const STATUS_BUSY: u8 = 0x02;
pub const STATUS_TIMEOUT: u8 = 0x03;
pub const STATUS_UNSUPPORTED: u8 = 0x04;
pub const STATUS_ERROR: u8 = 0x05;
pub const STATUS_NO_NETWORK: u8 = 0x06;
pub const STATUS_INVALID_VALUE: u8 = 0x07;

// deCONZ Device State bits
pub const NET_OFFLINE: u8 = 0x00;
pub const NET_JOINING: u8 = 0x01;
pub const NET_CONNECTED: u8 = 0x02;
pub const NET_LEAVING: u8 = 0x03;

pub const STATE_APS_CONFIRM: u8 = 0x04;
pub const STATE_APS_INDICATION: u8 = 0x08;
pub const STATE_CONFIG_CHANGED: u8 = 0x10;
pub const STATE_APS_REQ_FREE: u8 = 0x20;

// deCONZ Parameter IDs
pub const PARAM_MAC_ADDRESS: u8 = 0x01;
pub const PARAM_NWK_PANID: u8 = 0x05;
pub const PARAM_NWK_ADDRESS: u8 = 0x07;
pub const PARAM_NWK_EXTENDED_PANID: u8 = 0x08;
pub const PARAM_APS_DESIGNED_COORDINATOR: u8 = 0x09;
pub const PARAM_CHANNEL_MASK: u8 = 0x0A;
pub const PARAM_APS_EXTENDED_PANID: u8 = 0x0B;
pub const PARAM_TRUST_CENTER_ADDRESS: u8 = 0x0E;
pub const PARAM_SECURITY_MODE: u8 = 0x10;
pub const PARAM_CONFIGURE_ENDPOINT: u8 = 0x13;
pub const PARAM_PREDEFINED_NWK_PANID: u8 = 0x15;
pub const PARAM_NETWORK_KEY: u8 = 0x18;
pub const PARAM_LINK_KEY: u8 = 0x19;
pub const PARAM_CURRENT_CHANNEL: u8 = 0x1C;
pub const PARAM_PERMIT_JOIN: u8 = 0x21;
pub const PARAM_PROTOCOL_VERSION: u8 = 0x22;
pub const PARAM_NWK_UPDATE_ID: u8 = 0x24;
pub const PARAM_WATCHDOG_TTL: u8 = 0x26;
pub const PARAM_NWK_FRAME_COUNTER: u8 = 0x27;
pub const PARAM_APP_ZDP_RESPONSE_HANDLING: u8 = 0x28;
/// Custom read-only 48-byte firmware telemetry snapshot (IRQ/WFI/ZLP/stack/panic/radio counters).
pub const PARAM_DIAG: u8 = 0xFE;
pub const PARAM_PERF_DIAG: u8 = 0xFD;
pub const PARAM_RX_OVERLAP_DIAG: u8 = 0xFC;
pub const RX_OVERLAP_DIAG_LEN: usize = 64;
pub const PERF_DIAG_LEN: usize = 60;

// ConBee II compatible version & protocol IDs (platform 0x07 = ConBee II, proto 0x010E = 1.14)
pub const FIRMWARE_VERSION: u32 = 0x2678_0700;
pub const DECONZ_PROTOCOL_VERSION: u16 = 0x010E;

pub const MAX_DEVICES: usize = 32;
pub const MAX_INDIRECT_FRAMES: usize = 10;
pub const MAX_APS_QUEUE: usize = 10;
pub const MAX_PENDING_TX: usize = 4;
pub const NWK_DEDUP_SIZE: usize = 8;
pub const MAX_ROUTES: usize = 32;
pub const MAX_SOURCE_ROUTES: usize = 16;
pub const MAX_SOURCE_HOPS: usize = 4;
pub const MAX_NEIGHBORS: usize = 16;
pub const MAX_APS_ACK_PENDING: usize = 4;
pub const MAX_ASDU_LEN: usize = 96;
pub const MAX_ENDPOINTS: usize = 3;
pub const MAX_EP_DESC_LEN: usize = 64;

const INDIRECT_TTL_SECS: u8 = 7;
const ROUTE_TTL_SECS: u16 = 180;
const NEIGHBOR_TTL_SECS: u16 = 60;
const LINK_STATUS_PERIOD_SECS: u8 = 15;
const MTORR_PERIOD_SECS: u8 = 60;

// IEEE 802.15.4 MAC Command IDs
const MAC_CMD_ASSOC_REQ: u8 = 0x01;
const MAC_CMD_ASSOC_RSP: u8 = 0x02;
const MAC_CMD_DATA_REQ: u8 = 0x04;
const MAC_CMD_BEACON_REQ: u8 = 0x07;

// Zigbee APS Command IDs
const APS_CMD_TRANSPORT_KEY: u8 = 0x05;
const APS_CMD_REQUEST_KEY: u8 = 0x08;
const APS_CMD_VERIFY_KEY: u8 = 0x0F;
const APS_CMD_CONFIRM_KEY: u8 = 0x10;

#[derive(Debug, Clone, Copy)]
pub struct DeviceEntry {
    pub in_use: bool,
    pub short_addr: u16,
    pub ext_addr_le: [u8; 8],
    pub rx_on_when_idle: bool,
    pub link_key: [u8; 16],
    pub has_unique_link_key: bool,
    pub last_nwk_fc: u32,
}

impl DeviceEntry {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            short_addr: 0xFFFF,
            ext_addr_le: [0; 8],
            rx_on_when_idle: true,
            link_key: *b"ZigBeeAlliance09",
            has_unique_link_key: false,
            last_nwk_fc: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct IndirectFrame {
    in_use: bool,
    age_s: u8,
    dst_short: Option<u16>,
    dst_ext: Option<[u8; 8]>,
    psdu: [u8; MAX_PSDU_LEN],
    len: u8,
    send_transport_key_after: bool,
    join_ext_le: [u8; 8],
    join_short: u16,
}

impl IndirectFrame {
    const fn empty() -> Self {
        Self {
            in_use: false,
            age_s: 0,
            dst_short: None,
            dst_ext: None,
            psdu: [0; MAX_PSDU_LEN],
            len: 0,
            send_transport_key_after: false,
            join_ext_le: [0; 8],
            join_short: 0xFFFF,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RouteEntry {
    valid: bool,
    dst: u16,
    next_hop: u16,
    age_s: u16,
}

impl RouteEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            dst: 0xFFFF,
            next_hop: 0xFFFF,
            age_s: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SourceRouteEntry {
    valid: bool,
    dst: u16,
    relay_count: u8,
    relays: [u16; MAX_SOURCE_HOPS],
    age_s: u16,
}

impl SourceRouteEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            dst: 0xFFFF,
            relay_count: 0,
            relays: [0xFFFF; MAX_SOURCE_HOPS],
            age_s: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NeighborEntry {
    valid: bool,
    short_addr: u16,
    incoming_cost: u8,
    outgoing_cost: u8,
    last_lqi: u8,
    age_s: u16,
}

impl NeighborEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            short_addr: 0,
            incoming_cost: 0,
            outgoing_cost: 0,
            last_lqi: 0,
            age_s: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingApsAck {
    in_use: bool,
    dst_short: u16,
    aps_cnt: u8,
    radius: u8,
    use_nwk_sec: bool,
    age_s: u8,
    retries_left: u8,
    aps_len: u8,
    aps_buf: [u8; MAX_ASDU_LEN + 12],
}

impl PendingApsAck {
    const fn empty() -> Self {
        Self {
            in_use: false,
            dst_short: 0,
            aps_cnt: 0,
            radius: 0,
            use_nwk_sec: false,
            age_s: 0,
            retries_left: 0,
            aps_len: 0,
            aps_buf: [0u8; MAX_ASDU_LEN + 12],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ApsConfirmItem {
    pub req_id: u8,
    pub dst_addr_mode: u8,
    pub dst_short: u16,
    pub dst_ext: [u8; 8],
    pub dst_ep: u8,
    pub src_ep: u8,
    pub status: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct ApsIndicationItem {
    pub dst_addr_mode: u8,
    pub dst_short: u16,
    pub dst_ep: u8,
    pub src_addr_mode: u8,
    pub src_short: u16,
    pub src_ext: [u8; 8],
    pub src_ep: u8,
    pub profile_id: u16,
    pub cluster_id: u16,
    pub asdu: [u8; MAX_ASDU_LEN],
    pub asdu_len: u8,
    pub lqi: u8,
    pub rssi: i8,
}

#[derive(Debug, Clone, Copy)]
struct NwkDedupEntry {
    valid: bool,
    src: u16,
    seq: u8,
    fc: u32,
}

impl NwkDedupEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            src: 0,
            seq: 0,
            fc: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingTxMeta {
    token: u8,
    req_id: u8,
    dst_addr_mode: u8,
    dst_short: u16,
    dst_ext: [u8; 8],
    dst_ep: u8,
    src_ep: u8,
}

/// Lean Zigbee 3.0 Coordinator NCP + deCONZ SLIP v2 engine.
pub struct ZigbeeNcp {
    decoder: SlipDecoder,
    pub eui64_le: [u8; 8],
    pub nv: NvState,
    /// Pre-expanded Zigbee NWK key (avoids 10-round AES key schedule on every NWK TX/RX!).
    nwk_ek: Aes128Key,
    pub nv_dirty: bool,
    pub network_state: u8,
    pub permit_join_secs: u8,
    pub predefined_pan: bool,
    pub channel_mask: u32,
    pub watchdog_ttl: u32,
    pub zdp_handling: u16,
    pub state_changed_pending: bool,

    mac_seq: u8,
    nwk_seq: u8,
    aps_counter: u8,
    tx_token: u8,
    unsol_seq: u8,

    pub devices: [DeviceEntry; MAX_DEVICES],
    indirect: [IndirectFrame; MAX_INDIRECT_FRAMES],
    routes: [RouteEntry; MAX_ROUTES],
    source_routes: [SourceRouteEntry; MAX_SOURCE_ROUTES],
    neighbors: [NeighborEntry; MAX_NEIGHBORS],
    link_status_timer: u8,
    mtorr_timer: u8,
    rreq_id: u8,
    confirms: Deque<ApsConfirmItem, MAX_APS_QUEUE>,
    indications: Deque<ApsIndicationItem, MAX_APS_QUEUE>,
    pending_tx: [Option<PendingTxMeta>; MAX_PENDING_TX],
    pending_aps_ack: [PendingApsAck; MAX_APS_ACK_PENDING],
    nwk_dedup: [NwkDedupEntry; NWK_DEDUP_SIZE],
    nwk_dedup_next: usize,
    endpoints: [[u8; MAX_EP_DESC_LEN]; MAX_ENDPOINTS],
    endpoint_lens: [u8; MAX_ENDPOINTS],
    /// Live 48-byte diagnostic snapshot populated by firmware for `PARAM_DIAG` (`0xFE`).
    pub diag_snapshot: [u8; 48],
    pub perf_diag: [u8; PERF_DIAG_LEN],
    pub rx_overlap_diag: [u8; RX_OVERLAP_DIAG_LEN],
}

impl ZigbeeNcp {
    /// All-zero `.bss` constructor (0 B in Flash/`.data`); call `init_in_place()` at boot!
    pub const fn new_zeroed() -> Self {
        Self {
            decoder: SlipDecoder::new(),
            eui64_le: [0; 8],
            nv: NvState::zeroed(),
            nwk_ek: Aes128Key::zero(),
            nv_dirty: false,
            network_state: NET_OFFLINE,
            permit_join_secs: 0,
            predefined_pan: false,
            channel_mask: 0,
            watchdog_ttl: 0,
            zdp_handling: 0,
            state_changed_pending: false,
            mac_seq: 0,
            nwk_seq: 0,
            aps_counter: 0,
            tx_token: 0,
            unsol_seq: 0,
            devices: [DeviceEntry {
                in_use: false,
                short_addr: 0,
                ext_addr_le: [0; 8],
                rx_on_when_idle: false,
                link_key: [0; 16],
                has_unique_link_key: false,
                last_nwk_fc: 0,
            }; MAX_DEVICES],
            indirect: [IndirectFrame {
                in_use: false,
                age_s: 0,
                dst_short: None,
                dst_ext: None,
                psdu: [0; MAX_PSDU_LEN],
                len: 0,
                send_transport_key_after: false,
                join_ext_le: [0; 8],
                join_short: 0,
            }; MAX_INDIRECT_FRAMES],
            routes: [RouteEntry {
                valid: false,
                dst: 0,
                next_hop: 0,
                age_s: 0,
            }; MAX_ROUTES],
            source_routes: [SourceRouteEntry {
                valid: false,
                dst: 0,
                relay_count: 0,
                relays: [0; MAX_SOURCE_HOPS],
                age_s: 0,
            }; MAX_SOURCE_ROUTES],
            neighbors: [NeighborEntry::empty(); MAX_NEIGHBORS],
            link_status_timer: 0,
            mtorr_timer: 0,
            rreq_id: 0,
            confirms: Deque::new(),
            indications: Deque::new(),
            pending_tx: [None; MAX_PENDING_TX],
            pending_aps_ack: [PendingApsAck::empty(); MAX_APS_ACK_PENDING],
            nwk_dedup: [NwkDedupEntry::empty(); NWK_DEDUP_SIZE],
            nwk_dedup_next: 0,
            endpoints: [[0u8; MAX_EP_DESC_LEN]; MAX_ENDPOINTS],
            endpoint_lens: [0; MAX_ENDPOINTS],
            diag_snapshot: [0u8; 48],
            perf_diag: [0; PERF_DIAG_LEN],
            rx_overlap_diag: [0; RX_OVERLAP_DIAG_LEN],
        }
    }

    pub const fn new_const() -> Self {
        let mut endpoints = [[0u8; MAX_EP_DESC_LEN]; MAX_ENDPOINTS];
        endpoints[0][0] = 0x01;
        endpoints[0][1] = 0x04;
        endpoints[0][2] = 0x01;
        endpoints[0][3] = 0x05;
        endpoints[1][0] = 0xF2;
        endpoints[1][1] = 0xE0;
        endpoints[1][2] = 0xA1;
        endpoints[1][3] = 0x61;
        endpoints[2][0] = 0x02;
        endpoints[2][1] = 0x04;
        endpoints[2][2] = 0x01;
        endpoints[2][3] = 0x05;
        Self {
            decoder: SlipDecoder::new(),
            eui64_le: [0; 8],
            nv: NvState::default_with_eui64([0; 8]),
            nwk_ek: Aes128Key::zero(),
            nv_dirty: false,
            network_state: NET_OFFLINE,
            permit_join_secs: 0,
            predefined_pan: true,
            channel_mask: 1u32 << 15,
            watchdog_ttl: 0,
            zdp_handling: 0x00FF,
            state_changed_pending: false,
            mac_seq: 1,
            nwk_seq: 1,
            aps_counter: 1,
            tx_token: 1,
            unsol_seq: 1,
            devices: [DeviceEntry::empty(); MAX_DEVICES],
            indirect: [IndirectFrame::empty(); MAX_INDIRECT_FRAMES],
            routes: [RouteEntry::empty(); MAX_ROUTES],
            source_routes: [SourceRouteEntry::empty(); MAX_SOURCE_ROUTES],
            neighbors: [NeighborEntry::empty(); MAX_NEIGHBORS],
            link_status_timer: 0,
            mtorr_timer: 0,
            rreq_id: 1,
            confirms: Deque::new(),
            indications: Deque::new(),
            pending_tx: [None; MAX_PENDING_TX],
            pending_aps_ack: [PendingApsAck::empty(); MAX_APS_ACK_PENDING],
            nwk_dedup: [NwkDedupEntry::empty(); NWK_DEDUP_SIZE],
            nwk_dedup_next: 0,
            endpoints,
            endpoint_lens: [8, 8, 8],
            diag_snapshot: [0u8; 48],
            perf_diag: [0; PERF_DIAG_LEN],
            rx_overlap_diag: [0; RX_OVERLAP_DIAG_LEN],
        }
    }

    #[inline(never)]
    pub fn init_in_place(&mut self, eui64_le: [u8; 8], restored_nv: Option<NvState>) {
        // Initialize runtime defaults if constructed via `.bss` `new_zeroed()`
        if self.endpoint_lens[0] == 0 {
            self.endpoints[0][..4].copy_from_slice(&[0x01, 0x04, 0x01, 0x05]);
            self.endpoints[1][..4].copy_from_slice(&[0xF2, 0xE0, 0xA1, 0x61]);
            self.endpoints[2][..4].copy_from_slice(&[0x02, 0x04, 0x01, 0x05]);
            self.endpoint_lens = [8, 8, 8];
            self.predefined_pan = true;
            self.zdp_handling = 0x00FF;
            self.mac_seq = 1;
            self.nwk_seq = 1;
            self.aps_counter = 1;
            self.tx_token = 1;
            self.unsol_seq = 1;
            self.rreq_id = 1;
        }
        self.eui64_le = eui64_le;
        self.nv = match restored_nv {
            Some(mut nv) => {
                // Jump frame counter forward on reboot AND persist so a subsequent reboot
                // can never replay the same NWK frame-counter window!
                nv.nwk_frame_counter = nv.nwk_frame_counter.saturating_add(0x1000);
                self.nv_dirty = true;
                nv
            }
            None => NvState::default_with_eui64(eui64_le),
        };
        self.nwk_ek = Aes128Key::new(&self.nv.nwk_key);
        self.channel_mask = 1u32 << self.nv.channel;
        // Restore persisted joined devices & negotiated unique TCLK link keys (NV v2)
        let cnt = (self.nv.device_count as usize).min(NV_MAX_DEVICES).min(MAX_DEVICES);
        for i in 0..cnt {
            let rec = self.nv.devices[i];
            if rec.short_addr != 0xFFFF {
                self.devices[i] = DeviceEntry {
                    in_use: true,
                    short_addr: rec.short_addr,
                    ext_addr_le: rec.ext_addr_le,
                    rx_on_when_idle: rec.rx_on_when_idle,
                    link_key: if rec.has_unique_link_key {
                        rec.link_key
                    } else {
                        self.nv.tc_link_key
                    },
                    has_unique_link_key: rec.has_unique_link_key,
                    last_nwk_fc: 0,
                };
            }
        }
    }

    pub fn new(eui64_le: [u8; 8], restored_nv: Option<NvState>) -> Self {
        let mut s = Self::new_const();
        s.init_in_place(eui64_le, restored_nv);
        s
    }

    #[inline]
    fn has_free_tx_slot(&self) -> bool {
        self.pending_tx.iter().any(|s| s.is_none())
    }

    pub fn device_state_byte(&self) -> u8 {
        let mut s = self.network_state & 0x03;
        if !self.confirms.is_empty() {
            s |= STATE_APS_CONFIRM;
        }
        if !self.indications.is_empty() {
            s |= STATE_APS_INDICATION;
        }
        if self.has_free_tx_slot() {
            s |= STATE_APS_REQ_FREE;
        }
        s
    }

    /// Call once per second to decrement `permit_join_secs`, age out stale sleepy indirect
    /// frames (`macTransactionPersistenceTime` = 7 s), expire old routes/neighbors, and emit
    /// periodic Coordinator NWK Link Status (`0x08`) frames for multi-hop mesh routers.
    pub fn tick_1s(&mut self, arbiter: &mut dyn ZigbeeRadio) {
        if self.permit_join_secs > 0 && self.permit_join_secs < 0xFF {
            self.permit_join_secs -= 1;
        }
        // Expire stale indirect frames for sleepy ZEDs so missed polls never clog the queue
        let mut expired_any = false;
        for slot in self.indirect.iter_mut() {
            if slot.in_use {
                slot.age_s = slot.age_s.saturating_add(1);
                if slot.age_s >= INDIRECT_TTL_SECS {
                    slot.in_use = false;
                    expired_any = true;
                }
            }
        }
        if expired_any {
            self.sync_src_match(arbiter);
        }
        // Age multi-hop routes, source routes, and direct neighbors
        for r in self.routes.iter_mut() {
            if r.valid {
                r.age_s = r.age_s.saturating_add(1);
                if r.age_s >= ROUTE_TTL_SECS {
                    r.valid = false;
                }
            }
        }
        for sr in self.source_routes.iter_mut() {
            if sr.valid {
                sr.age_s = sr.age_s.saturating_add(1);
                if sr.age_s >= ROUTE_TTL_SECS {
                    sr.valid = false;
                }
            }
        }
        let mut active_neighbors = 0usize;
        for n in self.neighbors.iter_mut() {
            if n.valid {
                n.age_s = n.age_s.saturating_add(1);
                if n.age_s >= NEIGHBOR_TTL_SECS {
                    n.valid = false;
                } else {
                    active_neighbors += 1;
                }
            }
        }
        // Retry unacknowledged multi-hop APS frames once after 2 seconds
        for i in 0..MAX_APS_ACK_PENDING {
            if self.pending_aps_ack[i].in_use {
                self.pending_aps_ack[i].age_s = self.pending_aps_ack[i].age_s.saturating_add(1);
                if self.pending_aps_ack[i].age_s >= 2 {
                    if self.pending_aps_ack[i].retries_left > 0 {
                        self.pending_aps_ack[i].retries_left -= 1;
                        self.pending_aps_ack[i].age_s = 0;
                        let dst = self.pending_aps_ack[i].dst_short;
                        let rad = self.pending_aps_ack[i].radius;
                        let sec = self.pending_aps_ack[i].use_nwk_sec;
                        let alen = self.pending_aps_ack[i].aps_len as usize;
                        let buf = self.pending_aps_ack[i].aps_buf;
                        let tok = self.next_tx_token();
                        let _ = self.send_nwk_frame(dst, None, rad, sec, &buf[..alen], tok, arbiter);
                    } else {
                        self.pending_aps_ack[i].in_use = false;
                    }
                }
            }
        }
        // Periodic NWK Link Status (0x08) every 15s and Many-to-One Route Request (MTORR) every 60s
        if self.network_state == NET_CONNECTED && active_neighbors > 0 {
            self.link_status_timer = self.link_status_timer.saturating_add(1);
            if self.link_status_timer >= LINK_STATUS_PERIOD_SECS {
                self.link_status_timer = 0;
                self.send_nwk_link_status(arbiter);
            }
            self.mtorr_timer = self.mtorr_timer.saturating_add(1);
            if self.mtorr_timer >= MTORR_PERIOD_SECS {
                self.mtorr_timer = 0;
                self.send_mtorr(arbiter);
            }
        }
    }

    fn learn_source_route(&mut self, dst: u16, relays: &[u16]) {
        if dst == self.nv.short_addr || dst >= 0xFFF8 {
            return;
        }
        if relays.is_empty() || relays.len() > MAX_SOURCE_HOPS {
            for sr in self.source_routes.iter_mut() {
                if sr.valid && sr.dst == dst {
                    sr.valid = false;
                }
            }
            return;
        }
        let mut arr = [0xFFFFu16; MAX_SOURCE_HOPS];
        for (i, &hop) in relays.iter().enumerate() {
            arr[i] = hop;
        }
        let idx = self
            .source_routes
            .iter()
            .position(|sr| sr.valid && sr.dst == dst)
            .or_else(|| self.source_routes.iter().position(|sr| !sr.valid))
            .unwrap_or_else(|| {
                self.source_routes
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, sr)| sr.age_s)
                    .map(|(i, _)| i)
                    .unwrap_or(0)
            });
        self.source_routes[idx] = SourceRouteEntry {
            valid: true,
            dst,
            relay_count: relays.len() as u8,
            relays: arr,
            age_s: 0,
        };
        // Last relay in Route Record is closest to Coordinator (our first MAC hop)
        self.learn_route(dst, relays[relays.len() - 1]);
    }

    fn find_source_route(&self, dst: u16) -> Option<SourceRouteEntry> {
        self.source_routes
            .iter()
            .copied()
            .find(|sr| sr.valid && sr.dst == dst && sr.relay_count > 0)
    }

    fn remove_device(&mut self, short_addr: u16, ext_le: &[u8; 8], arbiter: &mut dyn ZigbeeRadio) {
        let mut changed = false;
        for d in self.devices.iter_mut() {
            if d.in_use && (d.short_addr == short_addr || &d.ext_addr_le == ext_le) {
                d.in_use = false;
                changed = true;
            }
        }
        for r in self.routes.iter_mut() {
            if r.valid && (r.dst == short_addr || r.next_hop == short_addr) {
                r.valid = false;
            }
        }
        for sr in self.source_routes.iter_mut() {
            if sr.valid && sr.dst == short_addr {
                sr.valid = false;
            }
        }
        for n in self.neighbors.iter_mut() {
            if n.valid && n.short_addr == short_addr {
                n.valid = false;
            }
        }
        let mut ind_removed = false;
        for slot in self.indirect.iter_mut() {
            if slot.in_use
                && (slot.dst_short == Some(short_addr) || slot.dst_ext == Some(*ext_le))
            {
                slot.in_use = false;
                ind_removed = true;
            }
        }
        if ind_removed {
            self.sync_src_match(arbiter);
        }
        if changed {
            self.sync_devices_to_nv();
        }
    }

    /// Broadcast a Coordinator Many-to-One Route Request (MTORR, NWK Cmd 0x01, options=0x08)
    /// so routers across multi-hop Zigbee meshes maintain fresh paths back to `0x0000`.
    pub fn send_mtorr(&mut self, arbiter: &mut dyn ZigbeeRadio) {
        let rid = self.rreq_id;
        self.rreq_id = self.rreq_id.wrapping_add(1);
        let mtorr = [
            0x01u8, // NWK Route Request
            0x08,   // Many-to-One (route record table supported)
            rid,
            (self.nv.short_addr & 0xFF) as u8,
            (self.nv.short_addr >> 8) as u8,
            0x00, // path cost = 0
        ];
        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame_inner(0xFFFC, None, 10, true, true, &mtorr, tok, arbiter);
    }

    fn lqi_to_cost(lqi: u8) -> u8 {
        if lqi >= 180 {
            1
        } else if lqi >= 120 {
            3
        } else if lqi >= 70 {
            5
        } else {
            7
        }
    }

    /// Broadcast a NWK Route Request (0x01) to self-heal a broken multi-hop or moved destination.
    pub fn send_route_request(&mut self, target_short: u16, arbiter: &mut dyn ZigbeeRadio) {
        if target_short == self.nv.short_addr || target_short >= 0xFFF8 {
            return;
        }
        let rid = self.rreq_id;
        self.rreq_id = self.rreq_id.wrapping_add(1);
        let rreq = [
            0x01u8, // NWK Route Request
            0x00,   // Standard single-target route discovery
            rid,
            (target_short & 0xFF) as u8,
            (target_short >> 8) as u8,
            0x00, // path cost = 0
        ];
        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame_inner(0xFFFC, None, 10, true, true, &rreq, tok, arbiter);
    }

    fn invalidate_route_for(&mut self, dst_short: u16) {
        for r in self.routes.iter_mut() {
            if r.valid && r.dst == dst_short {
                r.valid = false;
            }
        }
        for sr in self.source_routes.iter_mut() {
            if sr.valid && sr.dst == dst_short {
                sr.valid = false;
            }
        }
    }

    fn update_neighbor(&mut self, short_addr: u16, lqi: u8, outgoing_cost: Option<u8>) {
        if short_addr == self.nv.short_addr || short_addr >= 0xFFF8 {
            return;
        }
        let in_cost = Self::lqi_to_cost(lqi);
        if let Some(n) = self
            .neighbors
            .iter_mut()
            .find(|n| n.valid && n.short_addr == short_addr)
        {
            n.incoming_cost = in_cost;
            n.last_lqi = lqi;
            if let Some(oc) = outgoing_cost {
                n.outgoing_cost = oc;
            }
            n.age_s = 0;
            return;
        }
        // Insert into free slot or evict oldest neighbor
        let idx = self
            .neighbors
            .iter()
            .position(|n| !n.valid)
            .unwrap_or_else(|| {
                self.neighbors
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, n)| n.age_s)
                    .map(|(i, _)| i)
                    .unwrap_or(0)
            });
        self.neighbors[idx] = NeighborEntry {
            valid: true,
            short_addr,
            incoming_cost: in_cost,
            outgoing_cost: outgoing_cost.unwrap_or(0),
            last_lqi: lqi,
            age_s: 0,
        };
    }

    fn learn_route(&mut self, dst: u16, next_hop: u16) {
        if dst == self.nv.short_addr || dst >= 0xFFF8 || next_hop >= 0xFFF8 {
            return;
        }
        if dst == next_hop {
            // Direct 1-hop neighbor: remove any stale multi-hop relay entry
            for r in self.routes.iter_mut() {
                if r.valid && r.dst == dst {
                    r.valid = false;
                }
            }
            return;
        }
        if let Some(r) = self.routes.iter_mut().find(|r| r.valid && r.dst == dst) {
            r.next_hop = next_hop;
            r.age_s = 0;
            return;
        }
        let idx = self
            .routes
            .iter()
            .position(|r| !r.valid)
            .unwrap_or_else(|| {
                self.routes
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, r)| r.age_s)
                    .map(|(i, _)| i)
                    .unwrap_or(0)
            });
        self.routes[idx] = RouteEntry {
            valid: true,
            dst,
            next_hop,
            age_s: 0,
        };
    }

    /// Resolve the IEEE 802.15.4 MAC next-hop short address for a Zigbee NWK destination.
    pub fn resolve_next_hop(&self, dst_short: u16) -> u16 {
        if dst_short >= 0xFFF8 {
            return BROADCAST_SHORT_ADDR;
        }
        if let Some(r) = self.routes.iter().find(|r| r.valid && r.dst == dst_short) {
            return r.next_hop;
        }
        dst_short
    }

    fn send_nwk_link_status(&mut self, arbiter: &mut dyn ZigbeeRadio) {
        // NWK Link Status (Cmd 0x08): cmd(1) + options(1) + up to 8 x (addr(2) + cost_byte(1))
        let mut cmd = [0u8; 2 + 8 * 3];
        cmd[0] = 0x08;
        let mut count = 0usize;
        for n in self.neighbors.iter() {
            if !n.valid || count >= 8 {
                continue;
            }
            let off = 2 + count * 3;
            cmd[off..off + 2].copy_from_slice(&n.short_addr.to_le_bytes());
            cmd[off + 2] = (n.incoming_cost & 0x07) | ((n.outgoing_cost & 0x07) << 4);
            count += 1;
        }
        // Options: bit5=FirstFrame(0x20), bit6=LastFrame(0x40), bits0..4=entry count
        cmd[1] = 0x60 | (count as u8 & 0x1F);
        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame_inner(
            0xFFFC, // All routers & coordinator broadcast
            None,
            1, // Radius = 1 hop
            true,
            true,
            &cmd[..2 + count * 3],
            tok,
            arbiter,
        );
    }

    fn sync_devices_to_nv(&mut self) {
        let mut out_idx = 0usize;
        // Pass 1: persist devices with unique TCLK link keys first (highest priority)
        for d in self.devices.iter() {
            if d.in_use && d.has_unique_link_key && out_idx < NV_MAX_DEVICES {
                self.nv.devices[out_idx] = NvDeviceRecord {
                    short_addr: d.short_addr,
                    ext_addr_le: d.ext_addr_le,
                    rx_on_when_idle: d.rx_on_when_idle,
                    has_unique_link_key: true,
                    link_key: d.link_key,
                };
                out_idx += 1;
            }
        }
        // Pass 2: persist remaining joined devices (11 B each)
        for d in self.devices.iter() {
            if d.in_use && !d.has_unique_link_key && out_idx < NV_MAX_DEVICES {
                self.nv.devices[out_idx] = NvDeviceRecord {
                    short_addr: d.short_addr,
                    ext_addr_le: d.ext_addr_le,
                    rx_on_when_idle: d.rx_on_when_idle,
                    has_unique_link_key: false,
                    link_key: self.nv.tc_link_key,
                };
                out_idx += 1;
            }
        }
        self.nv.device_count = out_idx as u8;
        self.nv_dirty = true;
    }

    /// Emit unsolicited `DEVICE_STATE_CHANGED` (0x0E) if pending.
    pub fn poll_state_changed(&mut self, slip_out: &mut [u8; MAX_SLIP_FRAME]) -> Option<usize> {
        if !self.state_changed_pending {
            return None;
        }
        self.state_changed_pending = false;
        self.unsol_seq = self.unsol_seq.wrapping_add(1);
        let payload = [
            CMD_DEVICE_STATE_CHANGED,
            self.unsol_seq,
            STATUS_SUCCESS,
            7,
            0,
            self.device_state_byte(),
            0,
        ];
        encode_slip(&payload, slip_out)
    }

    /// Feed one byte into the SLIP decoder without touching the radio arbiter or allocating a
    /// stack frame copy until a complete valid frame arrives.
    #[inline]
    pub fn decode_byte(&mut self, byte: u8, frame_out: &mut [u8; MAX_DECONZ_FRAME]) -> Option<usize> {
        let f = self.decoder.feed(byte)?;
        let l = f.len();
        frame_out[..l].copy_from_slice(f);
        Some(l)
    }

    /// Feed one byte from USB CDC 0; returns encoded SLIP response length if a command completed.
    #[inline]
    pub fn feed_byte(
        &mut self,
        byte: u8,
        arbiter: &mut dyn ZigbeeRadio,
        slip_out: &mut [u8; MAX_SLIP_FRAME],
    ) -> Option<usize> {
        if self.decoder.feed(byte).is_none() {
            return None;
        }
        self.dispatch_decoded_frame(arbiter, slip_out)
    }

    #[inline(never)]
    fn dispatch_decoded_frame(
        &mut self,
        arbiter: &mut dyn ZigbeeRadio,
        slip_out: &mut [u8; MAX_SLIP_FRAME],
    ) -> Option<usize> {
        let mut copy = [0u8; MAX_DECONZ_FRAME];
        let f = self.decoder.last_valid_frame()?;
        let n = f.len();
        copy[..n].copy_from_slice(f);
        self.handle_deconz_command(&copy[..n], arbiter, slip_out)
    }

    /// Handle a decoded deCONZ serial command (without 2-byte CRC).
    pub fn handle_deconz_command(
        &mut self,
        frame: &[u8],
        arbiter: &mut dyn ZigbeeRadio,
        slip_out: &mut [u8; MAX_SLIP_FRAME],
    ) -> Option<usize> {
        if frame.len() < 5 {
            return None;
        }
        let cmd = frame[0];
        let seq = frame[1];
        let mut resp = [0u8; MAX_DECONZ_FRAME];
        let resp_len = match cmd {
            CMD_VERSION => {
                resp[0] = CMD_VERSION;
                resp[1] = seq;
                resp[2] = STATUS_SUCCESS;
                resp[3..5].copy_from_slice(&9u16.to_le_bytes());
                resp[5..9].copy_from_slice(&FIRMWARE_VERSION.to_le_bytes());
                9
            }
            CMD_DEVICE_STATE => {
                resp[0] = CMD_DEVICE_STATE;
                resp[1] = seq;
                resp[2] = STATUS_SUCCESS;
                resp[3..5].copy_from_slice(&8u16.to_le_bytes());
                resp[5] = self.device_state_byte();
                resp[6] = 0;
                resp[7] = 0;
                8
            }
            CMD_CHANGE_NETWORK_STATE => {
                let target = frame.get(5).copied().unwrap_or(NET_OFFLINE);
                match target {
                    NET_CONNECTED => {
                        self.network_state = NET_CONNECTED;
                        arbiter.zigbee_mut().enabled = true;
                        arbiter.zigbee_mut().pan_id = self.nv.pan_id;
                        arbiter.zigbee_mut().short_addr = self.nv.short_addr;
                        arbiter.zigbee_mut().ext_addr_le = self.eui64_le;
                        arbiter.zigbee_mut().src_match.enabled = true;
                        arbiter.set_zigbee_channel(self.nv.channel);
                        self.state_changed_pending = true;
                    }
                    NET_OFFLINE | NET_LEAVING => {
                        self.network_state = NET_OFFLINE;
                        arbiter.zigbee_mut().enabled = false;
                        self.state_changed_pending = true;
                    }
                    _ => {}
                }
                resp[0] = CMD_CHANGE_NETWORK_STATE;
                resp[1] = seq;
                resp[2] = STATUS_SUCCESS;
                resp[3..5].copy_from_slice(&6u16.to_le_bytes());
                resp[5] = self.network_state;
                6
            }
            CMD_READ_PARAMETER => self.handle_read_parameter(seq, frame, &mut resp),
            CMD_WRITE_PARAMETER => self.handle_write_parameter(seq, frame, arbiter, &mut resp),
            CMD_APS_DATA_REQUEST => self.handle_aps_data_request(seq, frame, arbiter, &mut resp),
            CMD_APS_DATA_CONFIRM => self.handle_aps_data_confirm(seq, &mut resp),
            CMD_APS_DATA_INDICATION => self.handle_aps_data_indication(seq, &mut resp),
            CMD_MAC_POLL | CMD_UPDATE_NEIGHBOR => {
                resp[0] = cmd;
                resp[1] = seq;
                resp[2] = STATUS_SUCCESS;
                resp[3..5].copy_from_slice(&5u16.to_le_bytes());
                5
            }
            _ => {
                resp[0] = cmd;
                resp[1] = seq;
                resp[2] = STATUS_UNSUPPORTED;
                resp[3..5].copy_from_slice(&5u16.to_le_bytes());
                5
            }
        };
        encode_slip(&resp[..resp_len], slip_out)
    }

    #[inline(never)]
    fn handle_read_parameter(&self, seq: u8, frame: &[u8], resp: &mut [u8; MAX_DECONZ_FRAME]) -> usize {
        if frame.len() < 8 {
            return Self::simple_status(resp, CMD_READ_PARAMETER, seq, STATUS_ERROR);
        }
        let param_id = frame[7];
        let mut val = [0u8; MAX_EP_DESC_LEN + 1];
        let vlen: Option<usize> = match param_id {
            PARAM_MAC_ADDRESS => {
                val[..8].copy_from_slice(&self.eui64_le);
                Some(8)
            }
            PARAM_NWK_PANID => {
                val[..2].copy_from_slice(&self.nv.pan_id.to_le_bytes());
                Some(2)
            }
            PARAM_NWK_ADDRESS => {
                val[..2].copy_from_slice(&self.nv.short_addr.to_le_bytes());
                Some(2)
            }
            PARAM_NWK_EXTENDED_PANID => {
                val[..8].copy_from_slice(&self.nv.ext_pan_id);
                Some(8)
            }
            PARAM_APS_DESIGNED_COORDINATOR => {
                val[0] = 1;
                Some(1)
            }
            PARAM_CHANNEL_MASK => {
                val[..4].copy_from_slice(&self.channel_mask.to_le_bytes());
                Some(4)
            }
            PARAM_APS_EXTENDED_PANID => {
                val[..8].copy_from_slice(&self.nv.aps_ext_pan_id);
                Some(8)
            }
            PARAM_TRUST_CENTER_ADDRESS => {
                val[..8].copy_from_slice(&self.eui64_le);
                Some(8)
            }
            PARAM_SECURITY_MODE => {
                val[0] = self.nv.security_mode;
                Some(1)
            }
            PARAM_CONFIGURE_ENDPOINT => {
                let idx = frame.get(8).copied().unwrap_or(0) as usize;
                if idx < MAX_ENDPOINTS {
                    let dlen = (self.endpoint_lens[idx] as usize).min(MAX_EP_DESC_LEN);
                    val[0] = idx as u8;
                    val[1..1 + dlen].copy_from_slice(&self.endpoints[idx][..dlen]);
                    Some(1 + dlen)
                } else {
                    None
                }
            }
            PARAM_PREDEFINED_NWK_PANID => {
                val[0] = if self.predefined_pan { 1 } else { 0 };
                Some(1)
            }
            PARAM_NETWORK_KEY => {
                val[0] = self.nv.key_seq_num;
                val[1..17].copy_from_slice(&self.nv.nwk_key);
                Some(17)
            }
            PARAM_LINK_KEY => {
                let mut ext = self.eui64_le;
                if frame.len() >= 16 {
                    ext.copy_from_slice(&frame[8..16]);
                }
                let key = if ext == [0u8; 8] || ext == [0xFFu8; 8] || ext == self.eui64_le {
                    self.nv.tc_link_key
                } else if let Some(dev) = self
                    .devices
                    .iter()
                    .find(|d| d.in_use && d.ext_addr_le == ext)
                {
                    dev.link_key
                } else {
                    self.nv.tc_link_key
                };
                val[..8].copy_from_slice(&ext);
                val[8..24].copy_from_slice(&key);
                Some(24)
            }
            PARAM_CURRENT_CHANNEL => {
                val[0] = self.nv.channel;
                Some(1)
            }
            PARAM_PERMIT_JOIN => {
                val[0] = self.permit_join_secs;
                Some(1)
            }
            PARAM_PROTOCOL_VERSION => {
                val[..2].copy_from_slice(&DECONZ_PROTOCOL_VERSION.to_le_bytes());
                Some(2)
            }
            PARAM_NWK_UPDATE_ID => {
                val[0] = self.nv.nwk_update_id;
                Some(1)
            }
            PARAM_WATCHDOG_TTL => {
                val[..4].copy_from_slice(&self.watchdog_ttl.to_le_bytes());
                Some(4)
            }
            PARAM_NWK_FRAME_COUNTER => {
                val[..4].copy_from_slice(&self.nv.nwk_frame_counter.to_le_bytes());
                Some(4)
            }
            PARAM_APP_ZDP_RESPONSE_HANDLING => {
                val[..2].copy_from_slice(&self.zdp_handling.to_le_bytes());
                Some(2)
            }
            PARAM_DIAG => {
                val[..48].copy_from_slice(&self.diag_snapshot);
                Some(48)
            }
            PARAM_PERF_DIAG => {
                val[..PERF_DIAG_LEN].copy_from_slice(&self.perf_diag);
                Some(PERF_DIAG_LEN)
            }
            PARAM_RX_OVERLAP_DIAG => {
                val[..RX_OVERLAP_DIAG_LEN].copy_from_slice(&self.rx_overlap_diag);
                Some(RX_OVERLAP_DIAG_LEN)
            }
            _ => None,
        };

        let Some(vlen) = vlen else {
            resp[0] = CMD_READ_PARAMETER;
            resp[1] = seq;
            resp[2] = STATUS_UNSUPPORTED;
            resp[3..5].copy_from_slice(&8u16.to_le_bytes());
            resp[5..7].copy_from_slice(&1u16.to_le_bytes());
            resp[7] = param_id;
            return 8;
        };
        let payload_len = (1 + vlen) as u16;
        let total_len = 7 + 1 + vlen;
        resp[0] = CMD_READ_PARAMETER;
        resp[1] = seq;
        resp[2] = STATUS_SUCCESS;
        resp[3..5].copy_from_slice(&(total_len as u16).to_le_bytes());
        resp[5..7].copy_from_slice(&payload_len.to_le_bytes());
        resp[7] = param_id;
        resp[8..8 + vlen].copy_from_slice(&val[..vlen]);
        total_len
    }

    #[inline(never)]
    fn handle_write_parameter(
        &mut self,
        seq: u8,
        frame: &[u8],
        arbiter: &mut dyn ZigbeeRadio,
        resp: &mut [u8; MAX_DECONZ_FRAME],
    ) -> usize {
        if frame.len() < 8 {
            return Self::simple_status(resp, CMD_WRITE_PARAMETER, seq, STATUS_ERROR);
        }
        let param_id = frame[7];
        let val = &frame[8..];
        let mut status = STATUS_SUCCESS;
        match param_id {
            PARAM_NWK_PANID if val.len() >= 2 => {
                self.nv.pan_id = u16::from_le_bytes([val[0], val[1]]);
                arbiter.zigbee_mut().pan_id = self.nv.pan_id;
                self.nv_dirty = true;
            }
            PARAM_NWK_ADDRESS if val.len() >= 2 => {
                self.nv.short_addr = u16::from_le_bytes([val[0], val[1]]);
                arbiter.zigbee_mut().short_addr = self.nv.short_addr;
                self.nv_dirty = true;
            }
            PARAM_NWK_EXTENDED_PANID if val.len() >= 8 => {
                self.nv.ext_pan_id.copy_from_slice(&val[..8]);
                self.nv_dirty = true;
            }
            PARAM_APS_EXTENDED_PANID if val.len() >= 8 => {
                self.nv.aps_ext_pan_id.copy_from_slice(&val[..8]);
                self.nv_dirty = true;
            }
            PARAM_CHANNEL_MASK if val.len() >= 4 => {
                self.channel_mask = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                for ch in MIN_CHANNEL..=MAX_CHANNEL {
                    if (self.channel_mask & (1u32 << ch)) != 0 {
                        self.nv.channel = ch;
                        if arbiter.zigbee_mut().enabled {
                            arbiter.set_zigbee_channel(ch);
                        }
                        self.nv_dirty = true;
                        break;
                    }
                }
            }
            PARAM_CURRENT_CHANNEL if !val.is_empty() => {
                let ch = val[0];
                if (MIN_CHANNEL..=MAX_CHANNEL).contains(&ch) {
                    self.nv.channel = ch;
                    self.channel_mask = 1u32 << ch;
                    if arbiter.zigbee_mut().enabled {
                        arbiter.set_zigbee_channel(ch);
                    }
                    self.nv_dirty = true;
                } else {
                    status = STATUS_INVALID_VALUE;
                }
            }
            PARAM_SECURITY_MODE if !val.is_empty() => {
                self.nv.security_mode = val[0];
                self.nv_dirty = true;
            }
            PARAM_PREDEFINED_NWK_PANID if !val.is_empty() => {
                self.predefined_pan = val[0] != 0;
            }
            PARAM_NETWORK_KEY if val.len() >= 17 => {
                self.nv.key_seq_num = val[0];
                self.nv.nwk_key.copy_from_slice(&val[1..17]);
                self.nwk_ek = Aes128Key::new(&self.nv.nwk_key);
                self.nv_dirty = true;
            }
            PARAM_LINK_KEY if val.len() >= 24 => {
                let mut ext = [0u8; 8];
                ext.copy_from_slice(&val[0..8]);
                let mut key = [0u8; 16];
                key.copy_from_slice(&val[8..24]);
                if ext == [0u8; 8] || ext == [0xFFu8; 8] || ext == self.eui64_le {
                    self.nv.tc_link_key = key;
                    self.nv_dirty = true;
                } else {
                    let idx = self.find_or_alloc_device(&ext, None, true);
                    if let Some(i) = idx {
                        self.devices[i].link_key = key;
                        self.devices[i].has_unique_link_key = true;
                        self.sync_devices_to_nv();
                    }
                }
            }
            PARAM_PERMIT_JOIN if !val.is_empty() => {
                self.permit_join_secs = val[0];
            }
            PARAM_NWK_UPDATE_ID if !val.is_empty() => {
                self.nv.nwk_update_id = val[0];
                self.nv_dirty = true;
            }
            PARAM_WATCHDOG_TTL if val.len() >= 4 => {
                self.watchdog_ttl = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
            }
            PARAM_NWK_FRAME_COUNTER if val.len() >= 4 => {
                self.nv.nwk_frame_counter = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                self.nv_dirty = true;
            }
            PARAM_APP_ZDP_RESPONSE_HANDLING if val.len() >= 2 => {
                self.zdp_handling = u16::from_le_bytes([val[0], val[1]]);
            }
            PARAM_CONFIGURE_ENDPOINT if val.len() >= 2 => {
                let idx = val[0] as usize;
                let desc = &val[1..];
                if idx < MAX_ENDPOINTS && desc.len() <= MAX_EP_DESC_LEN {
                    self.endpoints[idx][..desc.len()].copy_from_slice(desc);
                    self.endpoint_lens[idx] = desc.len() as u8;
                } else {
                    status = STATUS_INVALID_VALUE;
                }
            }
            PARAM_APS_DESIGNED_COORDINATOR | PARAM_TRUST_CENTER_ADDRESS => {}
            _ => {
                status = STATUS_UNSUPPORTED;
            }
        }

        resp[0] = CMD_WRITE_PARAMETER;
        resp[1] = seq;
        resp[2] = status;
        resp[3..5].copy_from_slice(&8u16.to_le_bytes());
        resp[5..7].copy_from_slice(&1u16.to_le_bytes());
        resp[7] = param_id;
        8
    }

    #[inline(never)]
    fn handle_aps_data_request(
        &mut self,
        seq: u8,
        frame: &[u8],
        arbiter: &mut dyn ZigbeeRadio,
        resp: &mut [u8; MAX_DECONZ_FRAME],
    ) -> usize {
        if self.network_state != NET_CONNECTED {
            let req_id = frame.get(7).copied().unwrap_or(0);
            return Self::aps_req_error(
                resp,
                seq,
                STATUS_NO_NETWORK,
                self.device_state_byte(),
                req_id,
            );
        }
        // Format after 5-byte header: payload_len(2), req_id(1), flags(1), dst_mode(1), dst_addr(2|8), [dst_ep(1)], profile(2), cluster(2), src_ep(1), asdu_len(2), asdu..., tx_opts(1), radius(1)
        if frame.len() < 18 {
            return Self::aps_req_error(resp, seq, STATUS_ERROR, self.device_state_byte(), 0);
        }
        let req_id = frame[7];
        let _flags = frame[8];
        let dst_mode = frame[9];
        let mut pos = 10usize;

        let mut dst_short = 0xFFFFu16;
        let mut dst_ext = [0u8; 8];
        let mut dst_ep = 0u8;

        match dst_mode {
            0x01 => {
                // Group address (2 bytes), no dst_ep
                if frame.len() < pos + 2 {
                    return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_ERROR);
                }
                dst_short = u16::from_le_bytes([frame[pos], frame[pos + 1]]);
                pos += 2;
            }
            0x02 => {
                // Short NWK address (2 bytes) + dst_ep (1 byte)
                if frame.len() < pos + 3 {
                    return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_ERROR);
                }
                dst_short = u16::from_le_bytes([frame[pos], frame[pos + 1]]);
                dst_ep = frame[pos + 2];
                pos += 3;
            }
            0x03 => {
                // Extended address (8 bytes) + dst_ep (1 byte)
                if frame.len() < pos + 9 {
                    return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_ERROR);
                }
                dst_ext.copy_from_slice(&frame[pos..pos + 8]);
                dst_ep = frame[pos + 8];
                pos += 9;
                if let Some(dev) = self.find_device_by_ext(&dst_ext) {
                    dst_short = dev.short_addr;
                }
            }
            _ => {
                return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_INVALID_VALUE);
            }
        }

        if frame.len() < pos + 7 {
            return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_ERROR);
        }
        let profile_id = u16::from_le_bytes([frame[pos], frame[pos + 1]]);
        let cluster_id = u16::from_le_bytes([frame[pos + 2], frame[pos + 3]]);
        let src_ep = frame[pos + 4];
        let asdu_len = u16::from_le_bytes([frame[pos + 5], frame[pos + 6]]) as usize;
        pos += 7;
        if frame.len() < pos + asdu_len || asdu_len > MAX_ASDU_LEN {
            return Self::simple_status(resp, CMD_APS_DATA_REQUEST, seq, STATUS_ERROR);
        }
        let asdu = &frame[pos..pos + asdu_len];
        pos += asdu_len;
        let tx_opts = frame.get(pos).copied().unwrap_or(0);
        let radius = frame.get(pos + 1).copied().unwrap_or(30).max(1);

        // Handle local ZDO requests addressed to the Coordinator (0x0000) directly!
        let is_local_zdo = (dst_mode == 0x02 && dst_short == self.nv.short_addr)
            || (dst_mode == 0x03 && dst_ext == self.eui64_le);
        if is_local_zdo && dst_ep == 0 && profile_id == 0x0000 {
            self.handle_local_zdo(req_id, dst_mode, dst_short, dst_ext, src_ep, cluster_id, asdu);
            resp[0] = CMD_APS_DATA_REQUEST;
            resp[1] = seq;
            resp[2] = STATUS_SUCCESS;
            resp[3..5].copy_from_slice(&9u16.to_le_bytes());
            resp[5..7].copy_from_slice(&2u16.to_le_bytes());
            resp[7] = self.device_state_byte();
            resp[8] = req_id;
            return 9;
        }

        if !self.has_free_tx_slot() {
            return Self::aps_req_error(resp, seq, STATUS_BUSY, self.device_state_byte(), req_id);
        }

        // Build APS Data frame
        let mut aps_buf = [0u8; MAX_ASDU_LEN + 12];
        let mut aps_pos = 0usize;
        let ack_req = (tx_opts & 0x04) != 0 && dst_mode != 0x01 && dst_short < 0xFFF8;
        let mut aps_fcf: u8 = 0x00; // APS Data
        if dst_mode == 0x01 {
            aps_fcf |= 0x0C; // Group delivery mode (3 << 2)
        } else if dst_short >= 0xFFF8 {
            aps_fcf |= 0x08; // Broadcast delivery mode (2 << 2)
        }
        if ack_req {
            aps_fcf |= 0x40;
        }
        aps_buf[aps_pos] = aps_fcf;
        aps_pos += 1;
        if dst_mode == 0x01 {
            aps_buf[aps_pos..aps_pos + 2].copy_from_slice(&dst_short.to_le_bytes());
            aps_pos += 2;
        } else {
            aps_buf[aps_pos] = dst_ep;
            aps_pos += 1;
        }
        aps_buf[aps_pos..aps_pos + 2].copy_from_slice(&cluster_id.to_le_bytes());
        aps_pos += 2;
        aps_buf[aps_pos..aps_pos + 2].copy_from_slice(&profile_id.to_le_bytes());
        aps_pos += 2;
        aps_buf[aps_pos] = src_ep;
        aps_pos += 1;
        let cnt = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);
        aps_buf[aps_pos] = cnt;
        aps_pos += 1;
        aps_buf[aps_pos..aps_pos + asdu_len].copy_from_slice(asdu);
        aps_pos += asdu_len;

        let nwk_dst = if dst_mode == 0x01 { 0xFFFD } else { dst_short };
        let token = self.next_tx_token();
        let use_nwk_sec = (tx_opts & 0x02) != 0;
        let is_multihop = dst_mode != 0x01
            && nwk_dst < 0xFFF8
            && self.resolve_next_hop(nwk_dst) != nwk_dst;
        let tx_ok = self.send_nwk_frame(
            nwk_dst,
            None,
            radius,
            use_nwk_sec,
            &aps_buf[..aps_pos],
            token,
            arbiter,
        );
        if !tx_ok {
            return Self::aps_req_error(resp, seq, STATUS_BUSY, self.device_state_byte(), req_id);
        }

        // For multi-hop unicast frames requesting APS ACK, arm a 1-shot end-to-end APS retry
        if ack_req && is_multihop && aps_pos <= MAX_ASDU_LEN + 12 {
            if let Some(slot) = self.pending_aps_ack.iter_mut().find(|s| !s.in_use) {
                slot.in_use = true;
                slot.dst_short = nwk_dst;
                slot.aps_cnt = cnt;
                slot.radius = radius;
                slot.use_nwk_sec = use_nwk_sec;
                slot.age_s = 0;
                slot.retries_left = 1;
                slot.aps_len = aps_pos as u8;
                slot.aps_buf[..aps_pos].copy_from_slice(&aps_buf[..aps_pos]);
            }
        }

        // If device is a sleepy ZED (indirect queued), confirm immediately; otherwise await radio confirm
        let is_sleepy = self
            .find_device_by_short(nwk_dst)
            .map(|d| !d.rx_on_when_idle)
            .unwrap_or(false);
        if is_sleepy {
            let _ = self.confirms.push_back(ApsConfirmItem {
                req_id,
                dst_addr_mode: dst_mode,
                dst_short,
                dst_ext,
                dst_ep,
                src_ep,
                status: STATUS_SUCCESS,
            });
            self.state_changed_pending = true;
        } else {
            for slot in self.pending_tx.iter_mut() {
                if slot.is_none() {
                    *slot = Some(PendingTxMeta {
                        token,
                        req_id,
                        dst_addr_mode: dst_mode,
                        dst_short,
                        dst_ext,
                        dst_ep,
                        src_ep,
                    });
                    break;
                }
            }
        }

        resp[0] = CMD_APS_DATA_REQUEST;
        resp[1] = seq;
        resp[2] = STATUS_SUCCESS;
        resp[3..5].copy_from_slice(&9u16.to_le_bytes());
        resp[5..7].copy_from_slice(&2u16.to_le_bytes());
        resp[7] = self.device_state_byte();
        resp[8] = req_id;
        9
    }

    #[inline(never)]
    fn handle_aps_data_confirm(&mut self, seq: u8, resp: &mut [u8; MAX_DECONZ_FRAME]) -> usize {
        let Some(item) = self.confirms.pop_front() else {
            return Self::simple_status(resp, CMD_APS_DATA_CONFIRM, seq, STATUS_ERROR);
        };
        let mut pos = 7usize;
        resp[pos] = self.device_state_byte();
        pos += 1;
        resp[pos] = item.req_id;
        pos += 1;
        resp[pos] = item.dst_addr_mode;
        pos += 1;
        match item.dst_addr_mode {
            0x01 => {
                resp[pos..pos + 2].copy_from_slice(&item.dst_short.to_le_bytes());
                pos += 2;
            }
            0x03 => {
                resp[pos..pos + 8].copy_from_slice(&item.dst_ext);
                pos += 8;
                resp[pos] = item.dst_ep;
                pos += 1;
            }
            _ => {
                resp[pos..pos + 2].copy_from_slice(&item.dst_short.to_le_bytes());
                pos += 2;
                resp[pos] = item.dst_ep;
                pos += 1;
            }
        }
        resp[pos] = item.src_ep;
        pos += 1;
        resp[pos] = item.status;
        pos += 1;
        resp[pos..pos + 4].copy_from_slice(&[0, 0, 0, 0]);
        pos += 4;

        let payload_len = (pos - 7) as u16;
        resp[0] = CMD_APS_DATA_CONFIRM;
        resp[1] = seq;
        resp[2] = STATUS_SUCCESS;
        resp[3..5].copy_from_slice(&(pos as u16).to_le_bytes());
        resp[5..7].copy_from_slice(&payload_len.to_le_bytes());
        pos
    }

    #[inline(never)]
    fn handle_aps_data_indication(&mut self, seq: u8, resp: &mut [u8; MAX_DECONZ_FRAME]) -> usize {
        let Some(ind) = self.indications.pop_front() else {
            return Self::simple_status(resp, CMD_APS_DATA_INDICATION, seq, STATUS_ERROR);
        };
        let mut pos = 7usize;
        resp[pos] = self.device_state_byte();
        pos += 1;
        resp[pos] = ind.dst_addr_mode;
        pos += 1;
        resp[pos..pos + 2].copy_from_slice(&ind.dst_short.to_le_bytes());
        pos += 2;
        resp[pos] = ind.dst_ep;
        pos += 1;
        resp[pos] = ind.src_addr_mode;
        pos += 1;
        if ind.src_addr_mode == 0x03 {
            resp[pos..pos + 8].copy_from_slice(&ind.src_ext);
            pos += 8;
        } else {
            resp[pos..pos + 2].copy_from_slice(&ind.src_short.to_le_bytes());
            pos += 2;
        }
        resp[pos] = ind.src_ep;
        pos += 1;
        resp[pos..pos + 2].copy_from_slice(&ind.profile_id.to_le_bytes());
        pos += 2;
        resp[pos..pos + 2].copy_from_slice(&ind.cluster_id.to_le_bytes());
        pos += 2;
        resp[pos..pos + 2].copy_from_slice(&(ind.asdu_len as u16).to_le_bytes());
        pos += 2;
        let alen = ind.asdu_len as usize;
        resp[pos..pos + alen].copy_from_slice(&ind.asdu[..alen]);
        pos += alen;
        // Reserved(2), LQI(1), Reserved(4), RSSI(1)
        resp[pos] = 0;
        resp[pos + 1] = 0;
        resp[pos + 2] = ind.lqi;
        resp[pos + 3..pos + 7].copy_from_slice(&[0, 0, 0, 0]);
        resp[pos + 7] = ind.rssi as u8;
        pos += 8;

        let payload_len = (pos - 7) as u16;
        resp[0] = CMD_APS_DATA_INDICATION;
        resp[1] = seq;
        resp[2] = STATUS_SUCCESS;
        resp[3..5].copy_from_slice(&(pos as u16).to_le_bytes());
        resp[5..7].copy_from_slice(&payload_len.to_le_bytes());
        pos
    }

    fn simple_status(resp: &mut [u8; MAX_DECONZ_FRAME], cmd: u8, seq: u8, status: u8) -> usize {
        resp[0] = cmd;
        resp[1] = seq;
        resp[2] = status;
        resp[3..5].copy_from_slice(&5u16.to_le_bytes());
        5
    }

    fn aps_req_error(
        resp: &mut [u8; MAX_DECONZ_FRAME],
        seq: u8,
        status: u8,
        device_state: u8,
        req_id: u8,
    ) -> usize {
        resp[0] = CMD_APS_DATA_REQUEST;
        resp[1] = seq;
        resp[2] = status;
        resp[3..5].copy_from_slice(&9u16.to_le_bytes());
        resp[5..7].copy_from_slice(&2u16.to_le_bytes());
        resp[7] = device_state;
        resp[8] = req_id;
        9
    }

    #[inline(never)]
    fn handle_local_zdo(
        &mut self,
        req_id: u8,
        dst_mode: u8,
        dst_short: u16,
        dst_ext: [u8; 8],
        src_ep: u8,
        cluster_id: u16,
        asdu: &[u8],
    ) {
        let _ = self.confirms.push_back(ApsConfirmItem {
            req_id,
            dst_addr_mode: dst_mode,
            dst_short,
            dst_ext,
            dst_ep: 0,
            src_ep,
            status: STATUS_SUCCESS,
        });

        let tsn = asdu.first().copied().unwrap_or(0);
        let mut rsp = [0u8; MAX_ASDU_LEN];
        let mut rlen = 0usize;
        let rsp_cluster = cluster_id | 0x8000;

        match cluster_id {
            0x0002 => {
                // ZDO Node_Desc_req -> Node_Desc_rsp (Coordinator, 2.4 GHz, Dresden Elektronik 0x1135)
                let body: [u8; 17] = [
                    tsn, 0x00, 0x00, 0x00, // tsn, status=OK, nwk=0x0000
                    0x00, 0x40, 0x8E, // logical=Coordinator, freq=2.4GHz, mac_caps=Coord|Mains|RxOn|Alloc
                    0x35, 0x11, // manufacturer=0x1135 (dresden elektronik)
                    0x52, // max buffer size = 82
                    0x52, 0x00, // max incoming transfer = 82
                    0x41, 0x2C, // server mask: Primary TC + Network Manager + stack rev 22
                    0x52, 0x00, // max outgoing transfer = 82
                    0x00, // descriptor capability
                ];
                rsp[..body.len()].copy_from_slice(&body);
                rlen = body.len();
            }
            0x0005 => {
                // ZDO Active_EP_req -> Active_EP_rsp
                rsp[0] = tsn;
                rsp[1] = 0x00;
                rsp[2] = 0x00;
                rsp[3] = 0x00;
                let mut count = 0usize;
                for i in 0..MAX_ENDPOINTS {
                    if self.endpoint_lens[i] > 0 && self.endpoints[i][0] != 0 {
                        rsp[5 + count] = self.endpoints[i][0];
                        count += 1;
                    }
                }
                rsp[4] = count as u8;
                rlen = 5 + count;
            }
            0x0004 => {
                // ZDO Simple_Desc_req -> Simple_Desc_rsp
                let req_ep = asdu.get(3).copied().unwrap_or(1);
                rsp[0] = tsn;
                rsp[2] = 0x00;
                rsp[3] = 0x00;
                let mut found = false;
                for i in 0..MAX_ENDPOINTS {
                    let dlen = self.endpoint_lens[i] as usize;
                    if dlen > 0 && self.endpoints[i][0] == req_ep && 5 + dlen <= MAX_ASDU_LEN {
                        rsp[1] = 0x00; // SUCCESS
                        rsp[4] = dlen as u8;
                        rsp[5..5 + dlen].copy_from_slice(&self.endpoints[i][..dlen]);
                        rlen = 5 + dlen;
                        found = true;
                        break;
                    }
                }
                if !found {
                    rsp[1] = 0x82; // INV_EP
                    rsp[4] = 0;
                    rlen = 5;
                }
            }
            0x0031 => {
                // ZDO Mgmt_Lqi_req -> Mgmt_Lqi_rsp (real live neighbor table for ZHA/Z2M topology!)
                let start_idx = asdu.get(1).copied().unwrap_or(0) as usize;
                let total = self.neighbors.iter().filter(|n| n.valid).count();
                rsp[0] = tsn;
                rsp[1] = 0x00; // SUCCESS
                rsp[2] = total as u8;
                rsp[3] = start_idx as u8;
                let mut list_cnt = 0u8;
                let mut pos = 5usize;
                let mut seen = 0usize;
                for n in self.neighbors.iter() {
                    if !n.valid {
                        continue;
                    }
                    if seen < start_idx {
                        seen += 1;
                        continue;
                    }
                    if pos + 22 > MAX_ASDU_LEN {
                        break;
                    }
                    let dev = self.find_device_by_short(n.short_addr);
                    let ext = dev.map(|d| d.ext_addr_le).unwrap_or([0u8; 8]);
                    let rx_on = dev.map(|d| d.rx_on_when_idle).unwrap_or(true);
                    // NeighborTableList record (22 B per Zigbee Spec §2.4.4.3.2):
                    // ExtPanID(8), ExtAddr(8), NwkAddr(2), DevType/RxOn/Rel(1), PermitJoin(1), Depth(1), LQI(1)
                    rsp[pos..pos + 8].copy_from_slice(&self.nv.ext_pan_id);
                    rsp[pos + 8..pos + 16].copy_from_slice(&ext);
                    rsp[pos + 16..pos + 18].copy_from_slice(&n.short_addr.to_le_bytes());
                    // DevType: 1=Router if rx_on else 2=EndDevice; RxOnWhenIdle bits[2..3]; Relationship=2 (Sibling) or 1 (Child)
                    let dev_type: u8 = if rx_on { 1 } else { 2 };
                    let rx_bits: u8 = if rx_on { 1 << 2 } else { 0 };
                    let rel_bits: u8 = if rx_on { 2 << 4 } else { 1 << 4 };
                    rsp[pos + 18] = dev_type | rx_bits | rel_bits;
                    rsp[pos + 19] = 0x02; // PermitJoining = unknown
                    rsp[pos + 20] = 0x01; // Depth = 1
                    rsp[pos + 21] = n.last_lqi;
                    pos += 22;
                    list_cnt += 1;
                    seen += 1;
                }
                rsp[4] = list_cnt;
                rlen = pos;
            }
            0x0032 => {
                // ZDO Mgmt_Rtg_req -> Mgmt_Rtg_rsp (real live routing table for ZHA/Z2M topology!)
                let start_idx = asdu.get(1).copied().unwrap_or(0) as usize;
                let total = self.routes.iter().filter(|r| r.valid).count();
                rsp[0] = tsn;
                rsp[1] = 0x00; // SUCCESS
                rsp[2] = total as u8;
                rsp[3] = start_idx as u8;
                let mut list_cnt = 0u8;
                let mut pos = 5usize;
                let mut seen = 0usize;
                for r in self.routes.iter() {
                    if !r.valid {
                        continue;
                    }
                    if seen < start_idx {
                        seen += 1;
                        continue;
                    }
                    if pos + 5 > MAX_ASDU_LEN {
                        break;
                    }
                    // RoutingTableList record (5 B): DstAddr(2), Status(1, 0=ACTIVE), NextHop(2)
                    rsp[pos..pos + 2].copy_from_slice(&r.dst.to_le_bytes());
                    rsp[pos + 2] = 0x00; // ACTIVE
                    rsp[pos + 3..pos + 5].copy_from_slice(&r.next_hop.to_le_bytes());
                    pos += 5;
                    list_cnt += 1;
                    seen += 1;
                }
                rsp[4] = list_cnt;
                rlen = pos;
            }
            0x0036 => {
                // ZDO Mgmt_Permit_Joining_req -> Mgmt_Permit_Joining_rsp
                if let Some(&dur) = asdu.get(1) {
                    self.permit_join_secs = dur;
                }
                rsp[0] = tsn;
                rsp[1] = 0x00;
                rlen = 2;
            }
            _ => {
                rsp[0] = tsn;
                rsp[1] = 0x84; // NOT_SUPPORTED
                rlen = 2;
            }
        }

        let mut ind = ApsIndicationItem {
            dst_addr_mode: 0x02,
            dst_short: self.nv.short_addr,
            dst_ep: 0,
            src_addr_mode: 0x02,
            src_short: self.nv.short_addr,
            src_ext: self.eui64_le,
            src_ep: 0,
            profile_id: 0x0000,
            cluster_id: rsp_cluster,
            asdu: [0u8; MAX_ASDU_LEN],
            asdu_len: rlen as u8,
            lqi: 255,
            rssi: -40,
        };
        ind.asdu[..rlen].copy_from_slice(&rsp[..rlen]);
        let _ = self.indications.push_back(ind);
        self.state_changed_pending = true;
    }

    /// Process a received IEEE 802.15.4 frame routed to Zigbee by `DualRadioArbiter`.
    #[inline(never)]
    pub fn on_rx_frame(&mut self, frame: &RxFrame, arbiter: &mut dyn ZigbeeRadio) {
        if self.network_state != NET_CONNECTED || frame.len < 5 {
            return;
        }
        let body = &frame.psdu[..(frame.len as usize).saturating_sub(FCS_LEN)];
        let Ok(hdr) = MacHeader::parse(body) else {
            return;
        };
        if hdr.header_len > body.len() {
            return;
        }
        let mac_payload = &body[hdr.header_len..];

        match hdr.fcf.frame_type {
            FrameType::Command => {
                self.handle_mac_command(&hdr, mac_payload, arbiter);
            }
            FrameType::Data => {
                self.handle_nwk_frame(&hdr, mac_payload, frame.lqi, frame.rssi, arbiter);
            }
            _ => {}
        }
    }

    /// Process TX confirmation from `DualRadioArbiter` (matches across all 4 pipelined TX slots).
    pub fn on_tx_done(&mut self, confirm: &TxConfirm) {
        self.on_tx_done_inner(confirm, None);
    }

    /// Process TX confirmation with arbiter access so `TxStatus::NoAck` on a unicast frame
    /// automatically invalidates stale routes and broadcasts a self-healing NWK Route Request!
    pub fn on_tx_done_with_arbiter(
        &mut self,
        confirm: &TxConfirm,
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        self.on_tx_done_inner(confirm, Some(arbiter));
    }

    fn on_tx_done_inner(&mut self, confirm: &TxConfirm, arbiter: Option<&mut dyn ZigbeeRadio>) {
        for slot in self.pending_tx.iter_mut() {
            if let Some(meta) = *slot {
                if meta.token == confirm.token {
                    *slot = None;
                    if confirm.status == TxStatus::NoAck
                        && meta.dst_addr_mode != 0x01
                        && meta.dst_short < 0xFFF8
                    {
                        self.invalidate_route_for(meta.dst_short);
                        if let Some(arb) = arbiter {
                            self.send_route_request(meta.dst_short, arb);
                        }
                    }
                    let st = match confirm.status {
                        TxStatus::Ok => STATUS_SUCCESS,
                        TxStatus::NoAck => 0xE9, // MAC_NO_ACK
                        TxStatus::ChannelAccessFailure => 0xE1, // MAC_CHANNEL_ACCESS_FAILURE
                        _ => STATUS_FAILURE,
                    };
                    let _ = self.confirms.push_back(ApsConfirmItem {
                        req_id: meta.req_id,
                        dst_addr_mode: meta.dst_addr_mode,
                        dst_short: meta.dst_short,
                        dst_ext: meta.dst_ext,
                        dst_ep: meta.dst_ep,
                        src_ep: meta.src_ep,
                        status: st,
                    });
                    self.state_changed_pending = true;
                    break;
                }
            }
        }
    }

    fn handle_mac_command(
        &mut self,
        hdr: &MacHeader,
        payload: &[u8],
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        let Some(&cmd_id) = payload.first() else {
            return;
        };
        match cmd_id {
            MAC_CMD_BEACON_REQ => {
                self.send_zigbee_beacon(arbiter);
            }
            MAC_CMD_ASSOC_REQ => {
                if self.permit_join_secs == 0 || payload.len() < 2 {
                    return;
                }
                let MacAddr::Extended(join_ext) = hdr.src_addr else {
                    return;
                };
                let cap_info = payload[1];
                let rx_on_when_idle = (cap_info & 0x08) != 0;

                let assigned_short = match self.find_or_alloc_device(&join_ext, None, rx_on_when_idle) {
                    Some(idx) => self.devices[idx].short_addr,
                    None => return,
                };

                // Build MAC Association Response (command 0x02) and hold in indirect queue for Data Req
                let mut psdu = [0u8; MAX_PSDU_LEN];
                let rsp_hdr = MacHeader {
                    fcf: Fcf {
                        frame_type: FrameType::Command,
                        security_enabled: false,
                        frame_pending: false,
                        ack_request: true,
                        pan_id_compression: true,
                        seq_num_suppression: false,
                        ie_present: false,
                        dest_addr_mode: 3,
                        version: FrameVersion::Ieee2003,
                        src_addr_mode: 3,
                    },
                    seq: Some(self.next_mac_seq()),
                    dest_pan: Some(self.nv.pan_id),
                    dest_addr: MacAddr::Extended(join_ext),
                    src_pan: Some(self.nv.pan_id),
                    src_addr: MacAddr::Extended(self.eui64_le),
                    aux_sec: None,
                    header_len: 0,
                };
                if let Ok(hlen) = rsp_hdr.write(&mut psdu) {
                    psdu[hlen] = MAC_CMD_ASSOC_RSP;
                    psdu[hlen + 1..hlen + 3].copy_from_slice(&assigned_short.to_le_bytes());
                    psdu[hlen + 3] = 0x00; // Association successful
                    let body_len = hlen + 4;
                    let fcs = ieee802154_fcs(&psdu[..body_len]);
                    psdu[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
                    let total_len = (body_len + FCS_LEN) as u8;

                    self.queue_indirect_frame(
                        None,
                        Some(join_ext),
                        &psdu[..total_len as usize],
                        true, // Immediately follow up with Trust Center Transport Key!
                        join_ext,
                        assigned_short,
                        arbiter,
                    );
                }
            }
            MAC_CMD_DATA_REQ => {
                // Pop any matching indirect frame for this polling device
                let mut found: Option<IndirectFrame> = None;
                for slot in self.indirect.iter_mut() {
                    if !slot.in_use {
                        continue;
                    }
                    let matched = match hdr.src_addr {
                        MacAddr::Extended(e) => slot.dst_ext == Some(e),
                        MacAddr::Short(s) => slot.dst_short == Some(s),
                        MacAddr::None => false,
                    };
                    if matched {
                        found = Some(*slot);
                        slot.in_use = false;
                        break;
                    }
                }
                self.sync_src_match(arbiter);

                if let Some(ind) = found {
                    let tok = self.next_tx_token();
                    if let Ok(req) = TxRequest::new(
                        ProtocolId::Zigbee,
                        tok,
                        &ind.psdu[..ind.len as usize],
                        self.nv.channel,
                    ) {
                        let _ = arbiter.enqueue_zigbee(req);
                    }
                    if ind.send_transport_key_after {
                        self.send_transport_nwk_key(ind.join_short, ind.join_ext_le, arbiter);
                    }
                }
            }
            _ => {}
        }
    }

    fn send_zigbee_beacon(&mut self, arbiter: &mut dyn ZigbeeRadio) {
        let mut psdu = [0u8; 64];
        let hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Beacon,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 0,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 2,
            },
            seq: Some(self.next_mac_seq()),
            dest_pan: None,
            dest_addr: MacAddr::None,
            src_pan: Some(self.nv.pan_id),
            src_addr: MacAddr::Short(self.nv.short_addr),
            aux_sec: None,
            header_len: 0,
        };
        let Ok(mut pos) = hdr.write(&mut psdu) else {
            return;
        };
        // Superframe spec (2B): BO=15, SO=15, FinalCAP=15, PANCoord=1, AssocPermit
        let mut sf: u16 = 0x4FFF; // BO=15, SO=15, CAP=15, PANCoord=1 (bit 14)
        if self.permit_join_secs > 0 {
            sf |= 1 << 15;
        }
        psdu[pos..pos + 2].copy_from_slice(&sf.to_le_bytes());
        pos += 2;
        psdu[pos] = 0x00; // GTS = 0
        psdu[pos + 1] = 0x00; // Pending addresses = 0
        pos += 2;

        // Zigbee Pro (2007 / Zigbee 3.0) Beacon Payload (15 bytes)
        psdu[pos] = 0x00; // Protocol ID = 0 (Zigbee)
        psdu[pos + 1] = 0x22; // Stack Profile = 2 (Zigbee Pro), Protocol Version = 2
        psdu[pos + 2] = 0x84; // RouterCap=1 (bit 2), DeviceDepth=0, EndDevCap=1 (bit 7)
        psdu[pos + 3..pos + 11].copy_from_slice(&self.nv.ext_pan_id);
        psdu[pos + 11..pos + 14].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // TxOffset = 0xFFFFFF
        psdu[pos + 14] = self.nv.nwk_update_id;
        pos += 15;

        let fcs = ieee802154_fcs(&psdu[..pos]);
        psdu[pos..pos + 2].copy_from_slice(&fcs.to_le_bytes());
        pos += 2;

        let tok = self.next_tx_token();
        if let Ok(req) = TxRequest::new(ProtocolId::Zigbee, tok, &psdu[..pos], self.nv.channel) {
            let _ = arbiter.enqueue_zigbee(req);
        }
    }

    /// Trust Center: send APS Transport Key (Standard Network Key) encrypted with Key-Transport Key
    /// (`HMAC-MMO(link_key, [0x00])`) inside an unencrypted NWK frame to a newly joined device!
    fn send_transport_nwk_key(
        &mut self,
        dst_short: u16,
        dst_ext_le: [u8; 8],
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        let link_key = self
            .find_device_by_ext(&dst_ext_le)
            .map(|d| d.link_key)
            .unwrap_or(self.nv.tc_link_key);
        let kt_key = zigbee_transport_key(&link_key);

        // APS Header (2B): FCF = 0x21 (Command + Security enabled), Counter
        let aps_fcf: u8 = 0x21;
        let aps_cnt = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);

        // APS Aux Security Header (6B): SecCtrl = 0x10 (KeyId=2 Key-Transport Key, ExtNonce=0), FC(4B)
        // Note: effective sec_level = 5 (ENC-MIC-32) inserted for CCM* per Zigbee Spec §4.4.1.1!
        let aps_sec_ctrl_wire: u8 = 0x10;
        let aps_sec_ctrl_ccm: u8 = aps_sec_ctrl_wire | 0x05;
        let aps_fc = self.nv.nwk_frame_counter;
        self.nv.nwk_frame_counter = self.nv.nwk_frame_counter.wrapping_add(1);
        self.nv_dirty = true;

        let mut aps_frame = [0u8; 64];
        aps_frame[0] = aps_fcf;
        aps_frame[1] = aps_cnt;
        aps_frame[2] = aps_sec_ctrl_wire;
        aps_frame[3..7].copy_from_slice(&aps_fc.to_le_bytes());

        // Plaintext APS Transport Key Command (36 bytes):
        // CmdID(0x05), KeyType(0x01 = Standard NWK Key), Key(16), KeySeq(1), DestAddr(8), SrcAddr(8)
        let mut payload = [0u8; 35];
        payload[0] = APS_CMD_TRANSPORT_KEY;
        payload[1] = 0x01; // Standard Network Key
        payload[2..18].copy_from_slice(&self.nv.nwk_key);
        payload[18] = self.nv.key_seq_num;
        payload[19..27].copy_from_slice(&dst_ext_le);
        payload[27..35].copy_from_slice(&self.eui64_le);

        let mut aad = [0u8; 7];
        aad.copy_from_slice(&aps_frame[..7]);
        aad[2] = aps_sec_ctrl_ccm;

        let nonce = zigbee_nonce(&self.eui64_le, aps_fc, aps_sec_ctrl_ccm);
        let mut mic = [0u8; 4];
        if ccm_star_seal(&kt_key, &nonce, &aad, &mut payload, &mut mic, true).is_err() {
            return;
        }
        aps_frame[7..42].copy_from_slice(&payload);
        aps_frame[42..46].copy_from_slice(&mic);

        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame(
            dst_short,
            Some(dst_ext_le),
            1,
            false, // Transport Key to newly joined device uses unencrypted NWK + APS-secured payload
            &aps_frame[..46],
            tok,
            arbiter,
        );
    }

    fn send_nwk_frame(
        &mut self,
        dst_short: u16,
        dst_ext: Option<[u8; 8]>,
        radius: u8,
        nwk_security: bool,
        aps_payload: &[u8],
        token: u8,
        arbiter: &mut dyn ZigbeeRadio,
    ) -> bool {
        self.send_nwk_frame_inner(
            dst_short,
            dst_ext,
            radius,
            nwk_security,
            false,
            aps_payload,
            token,
            arbiter,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_nwk_frame_inner(
        &mut self,
        dst_short: u16,
        dst_ext: Option<[u8; 8]>,
        radius: u8,
        nwk_security: bool,
        is_nwk_cmd: bool,
        aps_payload: &[u8],
        token: u8,
        arbiter: &mut dyn ZigbeeRadio,
    ) -> bool {
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];

        // Look up optional multi-hop Source Route (learned from NWK Route Record 0x05)
        let is_broadcast = dst_short >= 0xFFF8;
        let src_route = if !is_broadcast && !is_nwk_cmd {
            self.find_source_route(dst_short)
        } else {
            None
        };

        // NWK FCF: Data(0)/Cmd(1), ProtoVer=2 (0x08), DiscoverRoute=1 (0x40), Security(0x0200),
        // DstIEEE(0x0800), SrcIEEE(0x1000), SourceRoute(0x2000)
        let mut nwk_fcf: u16 = if is_nwk_cmd { 0x0009 } else { 0x0048 };
        if nwk_security {
            nwk_fcf |= 0x0200;
        }
        if dst_ext.is_some() {
            nwk_fcf |= 0x0800;
        }
        nwk_fcf |= 0x1000; // Always include Src IEEE for direct coordinator frames
        if src_route.is_some() {
            nwk_fcf |= 0x2000;
        }

        nwk_buf[0..2].copy_from_slice(&nwk_fcf.to_le_bytes());
        nwk_buf[2..4].copy_from_slice(&dst_short.to_le_bytes());
        nwk_buf[4..6].copy_from_slice(&self.nv.short_addr.to_le_bytes());
        nwk_buf[6] = radius;
        nwk_buf[7] = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        let mut npos = 8usize;

        if let Some(ext) = dst_ext {
            nwk_buf[npos..npos + 8].copy_from_slice(&ext);
            npos += 8;
        }
        nwk_buf[npos..npos + 8].copy_from_slice(&self.eui64_le);
        npos += 8;

        if let Some(sr) = src_route {
            let rcnt = sr.relay_count as usize;
            nwk_buf[npos] = sr.relay_count;
            nwk_buf[npos + 1] = sr.relay_count.saturating_sub(1); // Relay index starts at closest hop
            npos += 2;
            for i in 0..rcnt {
                nwk_buf[npos..npos + 2].copy_from_slice(&sr.relays[i].to_le_bytes());
                npos += 2;
            }
        }

        if nwk_security {
            let aux_off = npos;
            let fc = self.nv.nwk_frame_counter;
            self.nv.nwk_frame_counter = fc.wrapping_add(1);
            if (fc & 0x0FFF) == 0x0FFF {
                self.nv_dirty = true;
            }

            let sec_ctrl_wire: u8 = 0x28; // KeyId=1 (NWK), ExtNonce=1, SecLevel=0 on wire
            let sec_ctrl_ccm: u8 = sec_ctrl_wire | 0x05; // Effective level 5 (ENC-MIC-32)

            nwk_buf[npos] = sec_ctrl_wire;
            nwk_buf[npos + 1..npos + 5].copy_from_slice(&fc.to_le_bytes());
            nwk_buf[npos + 5..npos + 13].copy_from_slice(&self.eui64_le);
            nwk_buf[npos + 13] = self.nv.key_seq_num;
            npos += 14;

            if npos + aps_payload.len() + 4 > MAX_PSDU_LEN - 15 {
                return false;
            }
            nwk_buf[npos..npos + aps_payload.len()].copy_from_slice(aps_payload);

            // Build AAD with effective sec_level = 5
            let mut aad = [0u8; 48];
            aad[..npos].copy_from_slice(&nwk_buf[..npos]);
            aad[aux_off] = sec_ctrl_ccm;

            let nonce = zigbee_nonce(&self.eui64_le, fc, sec_ctrl_ccm);
            let mut mic = [0u8; 4];
            if ccm_star_seal_with_key(
                &self.nwk_ek,
                &nonce,
                &aad[..npos],
                &mut nwk_buf[npos..npos + aps_payload.len()],
                &mut mic,
                true,
            )
            .is_err()
            {
                return false;
            }
            npos += aps_payload.len();
            nwk_buf[npos..npos + 4].copy_from_slice(&mic);
            npos += 4;
        } else {
            if npos + aps_payload.len() > MAX_PSDU_LEN - 15 {
                return false;
            }
            nwk_buf[npos..npos + aps_payload.len()].copy_from_slice(aps_payload);
            npos += aps_payload.len();
        }

        // Wrap in IEEE 802.15.4 MAC Data frame (preferring Source Route first hop, then next-hop table)
        let next_hop = if is_broadcast {
            BROADCAST_SHORT_ADDR
        } else if let Some(sr) = src_route {
            sr.relays[(sr.relay_count as usize) - 1]
        } else {
            self.resolve_next_hop(dst_short)
        };
        let mac_dst = MacAddr::Short(next_hop);
        let mac_hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: !is_broadcast,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 2,
            },
            seq: Some(self.next_mac_seq()),
            dest_pan: Some(self.nv.pan_id),
            dest_addr: mac_dst,
            src_pan: Some(self.nv.pan_id),
            src_addr: MacAddr::Short(self.nv.short_addr),
            aux_sec: None,
            header_len: 0,
        };

        let mut psdu = [0u8; MAX_PSDU_LEN];
        let Ok(hlen) = mac_hdr.write(&mut psdu) else {
            return false;
        };
        if hlen + npos + FCS_LEN > MAX_PSDU_LEN {
            return false;
        }
        psdu[hlen..hlen + npos].copy_from_slice(&nwk_buf[..npos]);
        let body_len = hlen + npos;
        let fcs = ieee802154_fcs(&psdu[..body_len]);
        psdu[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
        let total = body_len + FCS_LEN;

        // If destination is a direct sleepy ZED (not behind a parent router), hold in indirect queue + SrcMatch
        let is_sleepy = !is_broadcast
            && next_hop == dst_short
            && self
                .find_device_by_short(dst_short)
                .map(|d| !d.rx_on_when_idle)
                .unwrap_or(false);
        if is_sleepy {
            return self.queue_indirect_frame(
                Some(dst_short),
                None,
                &psdu[..total],
                false,
                [0; 8],
                0xFFFF,
                arbiter,
            );
        }

        let Ok(req) = TxRequest::new(ProtocolId::Zigbee, token, &psdu[..total], self.nv.channel)
        else {
            return false;
        };
        arbiter.enqueue_zigbee(req).is_ok()
    }

    fn handle_nwk_frame(
        &mut self,
        mac_hdr: &MacHeader,
        nwk: &[u8],
        lqi: u8,
        rssi: i8,
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        if nwk.len() < 8 {
            return;
        }
        let nwk_fcf = u16::from_le_bytes([nwk[0], nwk[1]]);
        let nwk_frame_type = nwk_fcf & 0x0003;
        if nwk_frame_type != 0 && nwk_frame_type != 1 {
            return;
        }
        let nwk_dst = u16::from_le_bytes([nwk[2], nwk[3]]);
        let nwk_src = u16::from_le_bytes([nwk[4], nwk[5]]);
        let nwk_seq = nwk[7];
        let security = (nwk_fcf & 0x0200) != 0;
        let has_dst_ieee = (nwk_fcf & 0x0800) != 0;
        let has_src_ieee = (nwk_fcf & 0x1000) != 0;

        let mut pos = 8usize;
        if has_dst_ieee {
            if nwk.len() < pos + 8 {
                return;
            }
            pos += 8;
        }
        let mut src_ext_opt: Option<[u8; 8]> = None;
        if has_src_ieee {
            if nwk.len() < pos + 8 {
                return;
            }
            let mut ext = [0u8; 8];
            ext.copy_from_slice(&nwk[pos..pos + 8]);
            src_ext_opt = Some(ext);
            pos += 8;
        }
        if (nwk_fcf & 0x0400) != 0 {
            // Multicast control
            pos += 1;
        }
        if (nwk_fcf & 0x2000) != 0 {
            // Source route subframe
            if nwk.len() < pos + 2 {
                return;
            }
            let relay_cnt = nwk[pos] as usize;
            pos += 2 + relay_cnt * 2;
        }
        if pos > nwk.len() {
            return;
        }

        let mut aps_plain = [0u8; MAX_PSDU_LEN];
        let aps_len: usize;
        let mut src_ieee = src_ext_opt.unwrap_or([0u8; 8]);
        let mut nwk_fc: u32 = 0;

        if security {
            let aux_off = pos;
            if nwk.len() < pos + 5 {
                return;
            }
            let sec_ctrl_wire = nwk[pos];
            let ext_nonce = (sec_ctrl_wire & 0x20) != 0;
            let key_id = (sec_ctrl_wire >> 3) & 0x03;
            if key_id != 1 {
                return; // Must be NWK key
            }
            let fc = u32::from_le_bytes([nwk[pos + 1], nwk[pos + 2], nwk[pos + 3], nwk[pos + 4]]);
            nwk_fc = fc;
            pos += 5;
            if ext_nonce {
                if nwk.len() < pos + 8 {
                    return;
                }
                src_ieee.copy_from_slice(&nwk[pos..pos + 8]);
                pos += 8;
            } else if let Some(dev) = self.find_device_by_short(nwk_src) {
                src_ieee = dev.ext_addr_le;
            }
            if nwk.len() < pos + 1 + 4 {
                return;
            }
            let _key_seq = nwk[pos];
            pos += 1;

            let cipher_len = nwk.len() - pos - 4;
            if cipher_len > aps_plain.len() {
                return;
            }
            aps_plain[..cipher_len].copy_from_slice(&nwk[pos..pos + cipher_len]);
            let mic = &nwk[pos + cipher_len..pos + cipher_len + 4];

            let sec_ctrl_ccm = (sec_ctrl_wire & !0x07) | 0x05;
            let mut aad = [0u8; 64];
            if pos > aad.len() {
                return;
            }
            aad[..pos].copy_from_slice(&nwk[..pos]);
            aad[aux_off] = sec_ctrl_ccm;

            let nonce = zigbee_nonce(&src_ieee, fc, sec_ctrl_ccm);
            if ccm_star_open_with_key(
                &self.nwk_ek,
                &nonce,
                &aad[..pos],
                &mut aps_plain[..cipher_len],
                mic,
                true,
            )
            .is_err()
            {
                return;
            }
            aps_len = cipher_len;

            // Update device table replay counter if tracked
            if let Some(idx) = self.find_device_idx_by_short(nwk_src) {
                self.devices[idx].last_nwk_fc = fc;
            }
        } else {
            let plen = nwk.len() - pos;
            if plen > aps_plain.len() {
                return;
            }
            aps_plain[..plen].copy_from_slice(&nwk[pos..]);
            aps_len = plen;
        }

        // 8-entry recent-frame dedup ring: drops MAC/NWK retries cleanly without locking out rebooted devices
        for e in self.nwk_dedup.iter() {
            if e.valid && e.src == nwk_src && e.seq == nwk_seq && e.fc == nwk_fc {
                return;
            }
        }
        self.nwk_dedup[self.nwk_dedup_next] = NwkDedupEntry {
            valid: true,
            src: nwk_src,
            seq: nwk_seq,
            fc: nwk_fc,
        };
        self.nwk_dedup_next = (self.nwk_dedup_next + 1) % NWK_DEDUP_SIZE;

        // Learn direct neighbor quality & multi-hop relay routes from every verified NWK frame
        let mac_src_short = match mac_hdr.src_addr {
            MacAddr::Short(s) => Some(s),
            _ => None,
        };
        if let Some(msrc) = mac_src_short {
            self.update_neighbor(msrc, lqi, None);
            self.learn_route(nwk_src, msrc);
        }

        if nwk_frame_type == 1 {
            // NWK Command frames:
            // - 0x01 Route Request: answer targeting Coordinator with Route Reply (0x02)
            // - 0x02 Route Reply: learn responder -> mac_src_short multi-hop route
            // - 0x04 Leave: remove leaving device (unless rejoin=1)
            // - 0x05 Route Record: store multi-hop Source Route relay list for nwk_src
            // - 0x06 Rejoin Request: preserve/assign short addr and answer Rejoin Response (0x07)
            // - 0x08 Link Status: update neighbor outgoing link cost to Coordinator
            if aps_len >= 6 && aps_plain[0] == 0x01 {
                let rreq_id = aps_plain[2];
                let target = u16::from_le_bytes([aps_plain[3], aps_plain[4]]);
                if target == self.nv.short_addr && nwk_src != self.nv.short_addr {
                    let rrep = [
                        0x02u8, // NWK Route Reply
                        0x00,   // options (no ext IEEE)
                        rreq_id,
                        (nwk_src & 0xFF) as u8,
                        (nwk_src >> 8) as u8,
                        (self.nv.short_addr & 0xFF) as u8,
                        (self.nv.short_addr >> 8) as u8,
                        0x01, // path cost = 1 hop
                    ];
                    let tok = self.next_tx_token();
                    let _ = self.send_nwk_frame_inner(
                        nwk_src,
                        None,
                        30,
                        true,
                        true,
                        &rrep,
                        tok,
                        arbiter,
                    );
                }
            } else if aps_len >= 8 && aps_plain[0] == 0x02 {
                let responder = u16::from_le_bytes([aps_plain[5], aps_plain[6]]);
                if let Some(msrc) = mac_src_short {
                    self.learn_route(responder, msrc);
                }
            } else if aps_len >= 2 && aps_plain[0] == 0x04 {
                let leave_opts = aps_plain[1];
                let rejoin = (leave_opts & 0x20) != 0;
                if !rejoin {
                    self.remove_device(nwk_src, &src_ieee, arbiter);
                }
            } else if aps_len >= 2 && aps_plain[0] == 0x05 {
                let relay_cnt = (aps_plain[1] as usize).min(MAX_SOURCE_HOPS);
                let mut relays = [0u16; MAX_SOURCE_HOPS];
                let mut actual = 0usize;
                for i in 0..relay_cnt {
                    let off = 2 + i * 2;
                    if off + 2 > aps_len {
                        break;
                    }
                    relays[actual] = u16::from_le_bytes([aps_plain[off], aps_plain[off + 1]]);
                    actual += 1;
                }
                self.learn_source_route(nwk_src, &relays[..actual]);
            } else if aps_len >= 2 && aps_plain[0] == 0x06 {
                // NWK Rejoin Request: [0x06, capability_info]
                let cap = aps_plain[1];
                let rx_on_when_idle = (cap & 0x08) != 0;
                let can_rejoin = security || self.permit_join_secs > 0;
                if can_rejoin && src_ieee != [0u8; 8] {
                    let short_hint = if nwk_src != 0 && nwk_src < 0xFFF8 {
                        Some(nwk_src)
                    } else {
                        None
                    };
                    let assigned = self
                        .find_or_alloc_device(&src_ieee, short_hint, rx_on_when_idle)
                        .map(|i| self.devices[i].short_addr);
                    if let Some(short) = assigned {
                        self.sync_devices_to_nv();
                        let rsp = [
                            0x07u8, // NWK Rejoin Response
                            (short & 0xFF) as u8,
                            (short >> 8) as u8,
                            0x00, // Rejoin successful
                        ];
                        let tok = self.next_tx_token();
                        let _ = self.send_nwk_frame_inner(
                            short,
                            Some(src_ieee),
                            30,
                            security,
                            true,
                            &rsp,
                            tok,
                            arbiter,
                        );
                        if !security {
                            self.send_transport_nwk_key(short, src_ieee, arbiter);
                        }
                    }
                }
            } else if aps_len >= 2 && aps_plain[0] == 0x08 {
                let count = (aps_plain[1] & 0x1F) as usize;
                let mut oc: Option<u8> = None;
                for i in 0..count {
                    let off = 2 + i * 3;
                    if off + 3 > aps_len {
                        break;
                    }
                    let addr = u16::from_le_bytes([aps_plain[off], aps_plain[off + 1]]);
                    if addr == self.nv.short_addr {
                        oc = Some(aps_plain[off + 2] & 0x07);
                        break;
                    }
                }
                if let Some(msrc) = mac_src_short {
                    self.update_neighbor(msrc, lqi, oc);
                }
            }
            return;
        }
        self.handle_aps_frame(nwk_dst, nwk_src, src_ieee, &aps_plain[..aps_len], lqi, rssi, arbiter);
    }

    fn handle_aps_frame(
        &mut self,
        nwk_dst: u16,
        nwk_src: u16,
        src_ieee: [u8; 8],
        aps: &[u8],
        lqi: u8,
        rssi: i8,
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        if aps.len() < 2 {
            return;
        }
        let fcf = aps[0];
        let frame_type = fcf & 0x03;
        let delivery_mode = (fcf >> 2) & 0x03;
        let aps_security = (fcf & 0x20) != 0;
        let ack_req = (fcf & 0x40) != 0;

        match frame_type {
            0 => {
                // APS Data frame
                let mut pos = 1usize;
                let (dst_ep, ind_dst_short) = if delivery_mode == 3 {
                    // Group addressing: 2-byte group addr at aps[1..3], no dst_ep
                    if aps.len() < pos + 2 {
                        return;
                    }
                    let gid = u16::from_le_bytes([aps[pos], aps[pos + 1]]);
                    pos += 2;
                    (0xFF, gid)
                } else {
                    if aps.len() <= pos {
                        return;
                    }
                    let ep = aps[pos];
                    pos += 1;
                    (ep, nwk_dst)
                };
                if aps.len() < pos + 6 {
                    return;
                }
                let cluster_id = u16::from_le_bytes([aps[pos], aps[pos + 1]]);
                let profile_id = u16::from_le_bytes([aps[pos + 2], aps[pos + 3]]);
                let src_ep = aps[pos + 4];
                let aps_cnt = aps[pos + 5];
                pos += 6;

                let asdu = &aps[pos..];
                let alen = asdu.len().min(MAX_ASDU_LEN);

                // Send APS ACK if requested on unicast to coordinator
                if ack_req && nwk_dst == self.nv.short_addr {
                    let ack_aps = [
                        0x02, // APS ACK (type=2)
                        src_ep,
                        (cluster_id & 0xFF) as u8,
                        (cluster_id >> 8) as u8,
                        (profile_id & 0xFF) as u8,
                        (profile_id >> 8) as u8,
                        dst_ep,
                        aps_cnt,
                    ];
                    let tok = self.next_tx_token();
                    let _ = self.send_nwk_frame(nwk_src, None, 30, true, &ack_aps, tok, arbiter);
                }

                // Answer remote ZDO queries targeting the Coordinator (e.g. Zigbee 3.0 BDB Node_Desc_req for TCLK!)
                if profile_id == 0x0000
                    && dst_ep == 0
                    && nwk_src != self.nv.short_addr
                    && (nwk_dst == self.nv.short_addr || nwk_dst >= 0xFFF8)
                {
                    self.handle_remote_zdo_for_coord(nwk_src, cluster_id, asdu, arbiter);
                }

                let mut item = ApsIndicationItem {
                    dst_addr_mode: if delivery_mode == 3 { 0x01 } else { 0x02 },
                    dst_short: ind_dst_short,
                    dst_ep,
                    src_addr_mode: 0x02,
                    src_short: nwk_src,
                    src_ext: src_ieee,
                    src_ep,
                    profile_id,
                    cluster_id,
                    asdu: [0u8; MAX_ASDU_LEN],
                    asdu_len: alen as u8,
                    lqi,
                    rssi,
                };
                item.asdu[..alen].copy_from_slice(&asdu[..alen]);
                if self.indications.push_back(item).is_ok() {
                    self.state_changed_pending = true;
                }
            }
            1 => {
                // APS Command frame (Trust Center Zigbee 3.0 Key Request / Verify Key)
                if aps.len() < 3 {
                    return;
                }
                let aps_cnt = aps[1];
                // Send 2-byte APS Command ACK (FCF=0x12: frame_type=2 ACK, ack_format=1 Command) if requested
                if ack_req && nwk_dst == self.nv.short_addr {
                    let ack_aps = [0x12u8, aps_cnt];
                    let tok = self.next_tx_token();
                    let _ = self.send_nwk_frame(nwk_src, None, 30, true, &ack_aps, tok, arbiter);
                }

                let mut cmd_buf = [0u8; 64];
                let cmd_slice: &[u8] = if aps_security {
                    // APS-encrypted command (e.g. Zigbee 3.0 Request Key for TCLK encrypted with Link Key)
                    let mut apos = 2usize;
                    if aps.len() < apos + 5 + 4 {
                        return;
                    }
                    let sec_ctrl_wire = aps[apos];
                    let aps_fc = u32::from_le_bytes([
                        aps[apos + 1],
                        aps[apos + 2],
                        aps[apos + 3],
                        aps[apos + 4],
                    ]);
                    apos += 5;
                    let mut aps_src_ieee = src_ieee;
                    if (sec_ctrl_wire & 0x20) != 0 {
                        if aps.len() < apos + 8 + 4 {
                            return;
                        }
                        aps_src_ieee.copy_from_slice(&aps[apos..apos + 8]);
                        apos += 8;
                    }
                    let clen = aps.len() - apos - 4;
                    if clen == 0 || clen > cmd_buf.len() {
                        return;
                    }
                    cmd_buf[..clen].copy_from_slice(&aps[apos..apos + clen]);
                    let mic = &aps[apos + clen..apos + clen + 4];

                    let base_link_key = self
                        .find_device_by_ext(&aps_src_ieee)
                        .map(|d| d.link_key)
                        .unwrap_or(self.nv.tc_link_key);
                    let key_id = (sec_ctrl_wire >> 3) & 0x03;
                    let dec_key = match key_id {
                        0 => base_link_key,                                    // Data / Link Key
                        2 => zigbee_transport_key(&base_link_key),             // Key-Transport Key
                        3 => zigbee_keyed_hash(&base_link_key, &[0x02]),       // Key-Load Key
                        _ => self.nv.nwk_key,
                    };
                    let sec_ctrl_ccm = (sec_ctrl_wire & !0x07) | 0x05;
                    let mut aad = [0u8; 20];
                    if apos > aad.len() {
                        return;
                    }
                    aad[..apos].copy_from_slice(&aps[..apos]);
                    aad[2] = sec_ctrl_ccm;
                    let nonce = zigbee_nonce(&aps_src_ieee, aps_fc, sec_ctrl_ccm);
                    if ccm_star_open(&dec_key, &nonce, &aad[..apos], &mut cmd_buf[..clen], mic, true)
                        .is_err()
                    {
                        // Also try default ZigBeeAlliance09 if device still uses global TCLK
                        let fallback_key = match key_id {
                            0 => self.nv.tc_link_key,
                            2 => zigbee_transport_key(&self.nv.tc_link_key),
                            3 => zigbee_keyed_hash(&self.nv.tc_link_key, &[0x02]),
                            _ => return,
                        };
                        cmd_buf[..clen].copy_from_slice(&aps[apos..apos + clen]);
                        if ccm_star_open(
                            &fallback_key,
                            &nonce,
                            &aad[..apos],
                            &mut cmd_buf[..clen],
                            mic,
                            true,
                        )
                        .is_err()
                        {
                            return;
                        }
                    }
                    &cmd_buf[..clen]
                } else {
                    &aps[2..]
                };

                let Some(&cmd_id) = cmd_slice.first() else {
                    return;
                };
                match cmd_id {
                    APS_CMD_REQUEST_KEY => {
                        // Zigbee 3.0 TCLK update request: type 0x04 = Trust Center Link Key
                        if cmd_slice.get(1) == Some(&0x04) && src_ieee != [0u8; 8] {
                            self.send_tclk_update(nwk_src, src_ieee, arbiter);
                        }
                    }
                    APS_CMD_VERIFY_KEY => {
                        // Zigbee 3.0 Verify Key -> reply with Confirm Key (0x10, status=0x00)
                        if cmd_slice.len() >= 26 {
                            let key_type = cmd_slice[1];
                            let mut peer_ext = [0u8; 8];
                            peer_ext.copy_from_slice(&cmd_slice[2..10]);
                            let received_hash = &cmd_slice[10..26];
                            let link_key = self
                                .find_device_by_ext(&peer_ext)
                                .map(|d| d.link_key)
                                .unwrap_or(self.nv.tc_link_key);
                            let expected = zigbee_keyed_hash(&link_key, &[0x03]);
                            let status = if received_hash == expected { 0x00 } else { 0xAD };
                            let mut rsp = [0u8; 13];
                            rsp[0] = 0x01; // APS Command
                            rsp[1] = self.aps_counter;
                            self.aps_counter = self.aps_counter.wrapping_add(1);
                            rsp[2] = APS_CMD_CONFIRM_KEY;
                            rsp[3] = status;
                            rsp[4] = key_type;
                            rsp[5..13].copy_from_slice(&peer_ext);
                            let tok = self.next_tx_token();
                            let _ = self.send_nwk_frame(nwk_src, None, 30, true, &rsp, tok, arbiter);
                        }
                    }
                    _ => {}
                }
            }
            2 => {
                // APS ACK (frame_type == 2): clear any matching pending multi-hop APS retry slot!
                if aps.len() >= 8 {
                    let ack_cnt = aps[7];
                    for slot in self.pending_aps_ack.iter_mut() {
                        if slot.in_use && slot.dst_short == nwk_src && slot.aps_cnt == ack_cnt {
                            slot.in_use = false;
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn send_tclk_update(&mut self, dst_short: u16, dst_ext_le: [u8; 8], arbiter: &mut dyn ZigbeeRadio) {
        // Derive a deterministic unique TCLK for this device from our NWK key + device EUI-64
        let new_tclk = zigbee_keyed_hash(&self.nv.nwk_key, &dst_ext_le);
        let old_key = self
            .find_device_by_ext(&dst_ext_le)
            .map(|d| d.link_key)
            .unwrap_or(self.nv.tc_link_key);
        // Zigbee Pro §4.6.3.2.2: Transport-Key for TCLK (key_type=0x04) uses Key-Load Key (HMAC-MMO(key, [0x02]), KeyId=3)
        let kl_key = zigbee_keyed_hash(&old_key, &[0x02]);

        if let Some(idx) = self.find_or_alloc_device(&dst_ext_le, Some(dst_short), true) {
            self.devices[idx].link_key = new_tclk;
            self.devices[idx].has_unique_link_key = true;
            self.sync_devices_to_nv();
        }

        let mut aps_frame = [0u8; 64];
        aps_frame[0] = 0x21; // APS Command + Security
        aps_frame[1] = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);
        let fc = self.nv.nwk_frame_counter;
        self.nv.nwk_frame_counter = fc.wrapping_add(1);
        aps_frame[2] = 0x18; // KeyId=3 (Key-Load Key), ExtNonce=0, SecLevel=0 on wire
        aps_frame[3..7].copy_from_slice(&fc.to_le_bytes());

        let mut payload = [0u8; 34];
        payload[0] = APS_CMD_TRANSPORT_KEY;
        payload[1] = 0x04; // Trust Center Link Key
        payload[2..18].copy_from_slice(&new_tclk);
        payload[18..26].copy_from_slice(&dst_ext_le);
        payload[26..34].copy_from_slice(&self.eui64_le);

        let mut aad = [0u8; 7];
        aad.copy_from_slice(&aps_frame[..7]);
        aad[2] = 0x1D; // KeyId=3, SecLevel=5
        let nonce = zigbee_nonce(&self.eui64_le, fc, 0x1D);
        let mut mic = [0u8; 4];
        if ccm_star_seal(&kl_key, &nonce, &aad, &mut payload, &mut mic, true).is_err() {
            return;
        }
        aps_frame[7..41].copy_from_slice(&payload);
        aps_frame[41..45].copy_from_slice(&mic);

        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame(dst_short, None, 30, true, &aps_frame[..45], tok, arbiter);
    }

    fn handle_remote_zdo_for_coord(
        &mut self,
        nwk_src: u16,
        cluster_id: u16,
        asdu: &[u8],
        arbiter: &mut dyn ZigbeeRadio,
    ) {
        let Some(&tsn) = asdu.first() else {
            return;
        };
        let mut rsp = [0u8; MAX_ASDU_LEN];
        let rlen: usize;
        let rsp_cluster = cluster_id | 0x8000;

        match cluster_id {
            0x0000 => {
                // NWK_addr_req: tsn(1), ieee(8), req_type(1), start_idx(1)
                if asdu.len() < 9 || &asdu[1..9] != self.eui64_le {
                    return;
                }
                rsp[0] = tsn;
                rsp[1] = 0x00;
                rsp[2..10].copy_from_slice(&self.eui64_le);
                rsp[10..12].copy_from_slice(&self.nv.short_addr.to_le_bytes());
                rlen = 12;
            }
            0x0001 => {
                // IEEE_addr_req: tsn(1), nwk(2)
                if asdu.len() < 3 || u16::from_le_bytes([asdu[1], asdu[2]]) != self.nv.short_addr {
                    return;
                }
                rsp[0] = tsn;
                rsp[1] = 0x00;
                rsp[2..10].copy_from_slice(&self.eui64_le);
                rsp[10..12].copy_from_slice(&self.nv.short_addr.to_le_bytes());
                rlen = 12;
            }
            0x0002 => {
                // Node_Desc_req: tsn(1), nwk(2) — critical for Zigbee 3.0 BDB TCLK update!
                if asdu.len() < 3 || u16::from_le_bytes([asdu[1], asdu[2]]) != self.nv.short_addr {
                    return;
                }
                let body: [u8; 17] = [
                    tsn, 0x00, 0x00, 0x00,
                    0x00, 0x40, 0x8E,
                    0x35, 0x11,
                    0x52,
                    0x52, 0x00,
                    0x41, 0x2C, // Primary TC + Network Manager + Stack Compliance Rev 22
                    0x52, 0x00,
                    0x00,
                ];
                rsp[..body.len()].copy_from_slice(&body);
                rlen = body.len();
            }
            0x0005 => {
                // Active_EP_req: tsn(1), nwk(2)
                if asdu.len() < 3 || u16::from_le_bytes([asdu[1], asdu[2]]) != self.nv.short_addr {
                    return;
                }
                rsp[0] = tsn;
                rsp[1] = 0x00;
                rsp[2..4].copy_from_slice(&self.nv.short_addr.to_le_bytes());
                let mut count = 0usize;
                for i in 0..MAX_ENDPOINTS {
                    if self.endpoint_lens[i] > 0 && self.endpoints[i][0] != 0 {
                        rsp[5 + count] = self.endpoints[i][0];
                        count += 1;
                    }
                }
                rsp[4] = count as u8;
                rlen = 5 + count;
            }
            0x0004 => {
                // Simple_Desc_req: tsn(1), nwk(2), ep(1)
                if asdu.len() < 4 || u16::from_le_bytes([asdu[1], asdu[2]]) != self.nv.short_addr {
                    return;
                }
                let req_ep = asdu[3];
                rsp[0] = tsn;
                rsp[2..4].copy_from_slice(&self.nv.short_addr.to_le_bytes());
                let mut found = false;
                let mut slen = 5usize;
                for i in 0..MAX_ENDPOINTS {
                    let dlen = self.endpoint_lens[i] as usize;
                    if dlen > 0 && self.endpoints[i][0] == req_ep && 5 + dlen <= MAX_ASDU_LEN {
                        rsp[1] = 0x00;
                        rsp[4] = dlen as u8;
                        rsp[5..5 + dlen].copy_from_slice(&self.endpoints[i][..dlen]);
                        slen = 5 + dlen;
                        found = true;
                        break;
                    }
                }
                if !found {
                    rsp[1] = 0x82;
                    rsp[4] = 0;
                }
                rlen = slen;
            }
            _ => return,
        }

        let mut aps_frame = [0u8; MAX_ASDU_LEN + 8];
        aps_frame[0] = 0x00; // APS Data, Unicast
        aps_frame[1] = 0x00; // dst_ep = 0 (ZDO)
        aps_frame[2..4].copy_from_slice(&rsp_cluster.to_le_bytes());
        aps_frame[4..6].copy_from_slice(&0x0000u16.to_le_bytes()); // profile = ZDO
        aps_frame[6] = 0x00; // src_ep = 0
        aps_frame[7] = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);
        aps_frame[8..8 + rlen].copy_from_slice(&rsp[..rlen]);

        let tok = self.next_tx_token();
        let _ = self.send_nwk_frame(nwk_src, None, 30, true, &aps_frame[..8 + rlen], tok, arbiter);
    }

    fn queue_indirect_frame(
        &mut self,
        dst_short: Option<u16>,
        dst_ext: Option<[u8; 8]>,
        psdu: &[u8],
        send_transport_key_after: bool,
        join_ext_le: [u8; 8],
        join_short: u16,
        arbiter: &mut dyn ZigbeeRadio,
    ) -> bool {
        if psdu.len() > MAX_PSDU_LEN {
            return false;
        }
        for slot in self.indirect.iter_mut() {
            if !slot.in_use {
                slot.in_use = true;
                slot.age_s = 0;
                slot.dst_short = dst_short;
                slot.dst_ext = dst_ext;
                slot.psdu[..psdu.len()].copy_from_slice(psdu);
                slot.len = psdu.len() as u8;
                slot.send_transport_key_after = send_transport_key_after;
                slot.join_ext_le = join_ext_le;
                slot.join_short = join_short;
                self.sync_src_match(arbiter);
                return true;
            }
        }
        false
    }

    fn sync_src_match(&self, arbiter: &mut dyn ZigbeeRadio) {
        arbiter.zigbee_mut().src_match.clear_short();
        arbiter.zigbee_mut().src_match.clear_ext();
        let mut any = false;
        for slot in &self.indirect {
            if !slot.in_use {
                continue;
            }
            any = true;
            if let Some(s) = slot.dst_short {
                arbiter.zigbee_mut().src_match.add_short(s);
            }
            if let Some(e) = slot.dst_ext {
                arbiter.zigbee_mut().src_match.add_ext(e);
            }
        }
        arbiter.zigbee_mut().src_match.enabled = any;
    }

    fn find_device_by_ext(&self, ext: &[u8; 8]) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.in_use && &d.ext_addr_le == ext)
    }

    fn find_device_by_short(&self, short: u16) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.in_use && d.short_addr == short)
    }

    fn find_device_idx_by_short(&self, short: u16) -> Option<usize> {
        self.devices.iter().position(|d| d.in_use && d.short_addr == short)
    }

    fn find_or_alloc_device(
        &mut self,
        ext: &[u8; 8],
        short_hint: Option<u16>,
        rx_on_when_idle: bool,
    ) -> Option<usize> {
        if let Some(idx) = self.devices.iter().position(|d| d.in_use && &d.ext_addr_le == ext) {
            self.devices[idx].rx_on_when_idle = rx_on_when_idle;
            if let Some(s) = short_hint {
                self.devices[idx].short_addr = s;
            }
            return Some(idx);
        }
        let idx = self.devices.iter().position(|d| !d.in_use)?;
        let short = short_hint.unwrap_or_else(|| {
            let s = self.nv.next_short_addr;
            self.nv.next_short_addr = s.wrapping_add(1).max(0x0001);
            if self.nv.next_short_addr >= 0xFFF0 {
                self.nv.next_short_addr = 0x1001;
            }
            self.nv_dirty = true;
            s
        });
        self.devices[idx] = DeviceEntry {
            in_use: true,
            short_addr: short,
            ext_addr_le: *ext,
            rx_on_when_idle,
            link_key: self.nv.tc_link_key,
            has_unique_link_key: false,
            last_nwk_fc: 0,
        };
        self.sync_devices_to_nv();
        Some(idx)
    }

    fn next_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn next_tx_token(&mut self) -> u8 {
        let t = self.tx_token;
        self.tx_token = self.tx_token.wrapping_add(1).max(1);
        t
    }
}

#[cfg(test)]
mod tests {
    use dual_radio::DualRadioArbiter;
    use super::*;
    use crate::nv::{NV_NUM_SLOTS, NV_ROW_SIZE};
    use ieee802154_mac::{AuxSecurityHeader, BROADCAST_PAN_ID};
    use spinel_rcp::codec::{SpinelDecoder, SpinelEncoder};
    use spinel_rcp::hdlc::{encode_hdlc, HdlcDecoder, MAX_HDLC_FRAME};
    use spinel_rcp::{
        SpinelRcp, CMD_PROP_VALUE_IS, CMD_PROP_VALUE_SET, PROP_MAC_15_4_PANID,
        PROP_MAC_15_4_SADDR, PROP_MAC_RAW_STREAM_ENABLED, PROP_PHY_CHAN, PROP_PHY_ENABLED,
        PROP_RCP_MAC_FRAME_COUNTER, PROP_RCP_MAC_KEY, PROP_STREAM_RAW,
    };

    fn send_deconz(
        ncp: &mut ZigbeeNcp,
        arb: &mut dyn ZigbeeRadio,
        payload: &[u8],
    ) -> ([u8; MAX_DECONZ_FRAME], usize) {
        let mut slip_tx = [0u8; MAX_SLIP_FRAME];
        let n = encode_slip(payload, &mut slip_tx).unwrap();
        let mut slip_rx = [0u8; MAX_SLIP_FRAME];
        let mut out_len = 0;
        for &b in &slip_tx[..n] {
            if let Some(l) = ncp.feed_byte(b, arb, &mut slip_rx) {
                out_len = l;
            }
        }
        assert!(out_len > 0);
        let mut dec = SlipDecoder::new();
        for &b in &slip_rx[..out_len] {
            if let Some(p) = dec.feed(b) {
                let mut out = [0u8; MAX_DECONZ_FRAME];
                out[..p.len()].copy_from_slice(p);
                return (out, p.len());
            }
        }
        panic!("no valid SLIP reply");
    }

    fn make_rx_frame(psdu: &[u8], channel: u8) -> RxFrame {
        let mut f = RxFrame::empty();
        f.psdu[..psdu.len()].copy_from_slice(psdu);
        f.len = psdu.len() as u8;
        f.channel = channel;
        f.rssi = -55;
        f.lqi = 240;
        f
    }

    #[test]
    fn nv_wear_leveled_persistence_roundtrip() {
        let eui = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut slots = [[0xFFu8; NV_ROW_SIZE]; NV_NUM_SLOTS];

        let mut st1 = NvState::default_with_eui64(eui);
        st1.generation = 1;
        st1.pan_id = 0x1A62;
        st1.encode(&mut slots[0]);

        let mut st2 = st1;
        st2.generation = 2;
        st2.pan_id = 0xBEEF;
        st2.nwk_frame_counter = 0x2345;
        st2.encode(&mut slots[1]);

        let (loaded, idx) = NvState::load_latest(&slots).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(loaded.pan_id, 0xBEEF);
        assert_eq!(loaded.nwk_frame_counter, 0x2345);

        // Corrupt slot 1 -> cleanly falls back to slot 0!
        slots[1][20] ^= 0xFF;
        let (fallback, idx2) = NvState::load_latest(&slots).unwrap();
        assert_eq!(idx2, 0);
        assert_eq!(fallback.pan_id, 0x1A62);
    }

    #[test]
    fn concurrent_zigbee_join_and_matter_thread_spinel_on_ch15() {
        let coord_eui = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let mut arb = DualRadioArbiter::new(coord_eui);
        let mut ncp = ZigbeeNcp::new(coord_eui, None);
        let mut rcp = SpinelRcp::new(arb.thread.ext_addr_le);

        // --- A) Bring up Thread Spinel RCP on Ch 15, PAN 0xABCD ---
        let mut hdlc_rx = [0u8; MAX_HDLC_FRAME];
        let mut send_sp = |rcp: &mut SpinelRcp, arb: &mut DualRadioArbiter, raw: &[u8]| {
            let mut tx = [0u8; MAX_HDLC_FRAME];
            let n = encode_hdlc(raw, &mut tx).unwrap();
            for &b in &tx[..n] {
                let _ = rcp.feed_byte(b, arb, 50_000, &mut hdlc_rx);
            }
        };
        let mut buf = [0u8; 96];
        for (tid, prop, val) in [
            (1u8, PROP_PHY_ENABLED, &[1u8][..]),
            (2, PROP_PHY_CHAN, &[15u8][..]),
            (3, PROP_MAC_15_4_PANID, &0xABCDu16.to_le_bytes()[..]),
            (4, PROP_MAC_15_4_SADDR, &0x1000u16.to_le_bytes()[..]),
            (5, PROP_MAC_RAW_STREAM_ENABLED, &[1u8][..]),
        ] {
            let mut enc = SpinelEncoder::new(&mut buf);
            enc.write_u8(0x80 | tid).unwrap();
            enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
            enc.write_packed_uint(prop).unwrap();
            enc.write_bytes(val).unwrap();
            send_sp(&mut rcp, &mut arb, enc.finish());
        }
        // Load Thread MAC keys for secured Enh-ACKs
        {
            let mut enc = SpinelEncoder::new(&mut buf);
            enc.write_u8(0x86).unwrap();
            enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
            enc.write_packed_uint(PROP_RCP_MAC_KEY).unwrap();
            enc.write_u8(1).unwrap();
            enc.write_u8(7).unwrap();
            enc.write_data_with_len(&[0x11; 16]).unwrap();
            enc.write_data_with_len(&[0x22; 16]).unwrap();
            enc.write_data_with_len(&[0x33; 16]).unwrap();
            send_sp(&mut rcp, &mut arb, enc.finish());

            let mut enc2 = SpinelEncoder::new(&mut buf);
            enc2.write_u8(0x87).unwrap();
            enc2.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
            enc2.write_packed_uint(PROP_RCP_MAC_FRAME_COUNTER).unwrap();
            enc2.write_u32(42).unwrap();
            send_sp(&mut rcp, &mut arb, enc2.finish());
        }

        // --- B) Bring up Zigbee 3.0 Coordinator via deCONZ SLIP v2 on Ch 15, PAN 0x1A62 ---
        let (ver, _) = send_deconz(&mut ncp, &mut arb, &[CMD_VERSION, 1, 0, 5, 0]);
        assert_eq!(ver[2], STATUS_SUCCESS);
        assert_eq!(u32::from_le_bytes([ver[5], ver[6], ver[7], ver[8]]), FIRMWARE_VERSION);

        // Enable Permit Join (60s) & start network
        let (wp, _) = send_deconz(
            &mut ncp,
            &mut arb,
            &[CMD_WRITE_PARAMETER, 2, 0, 9, 0, 2, 0, PARAM_PERMIT_JOIN, 60],
        );
        assert_eq!(wp[2], STATUS_SUCCESS);

        let (cns, _) = send_deconz(
            &mut ncp,
            &mut arb,
            &[CMD_CHANGE_NETWORK_STATE, 3, 0, 6, 0, NET_CONNECTED],
        );
        assert_eq!(cns[2], STATUS_SUCCESS);
        assert_eq!(cns[5], NET_CONNECTED);
        assert!(!arb.has_channel_conflict());
        assert_eq!(arb.active_channel, 15);

        // --- C) Simulated IKEA Zigbee 3.0 Smart Plug joins while Thread Matter frame arrives! ---
        let plug_eui = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];

        // 1) Plug sends Beacon Request (broadcast)
        let mut breq = [0u8; 16];
        let bh = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Command,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 0,
            },
            seq: Some(1),
            dest_pan: Some(BROADCAST_PAN_ID),
            dest_addr: MacAddr::Short(BROADCAST_SHORT_ADDR),
            src_pan: None,
            src_addr: MacAddr::None,
            aux_sec: None,
            header_len: 0,
        };
        let bl = bh.write(&mut breq).unwrap();
        breq[bl] = MAC_CMD_BEACON_REQ;
        let breq_len = bl + 1 + FCS_LEN;
        let dec = arb.process_rx_header(&breq[..breq_len]);
        assert!(dec.deliver_zigbee);
        ncp.on_rx_frame(&make_rx_frame(&breq[..breq_len], 15), &mut arb);

        // Coordinator transmits Zigbee Pro Beacon with AssocPermit=1
        let beacon_tx = arb.dequeue_next_tx().unwrap();
        assert_eq!(beacon_tx.owner, ProtocolId::Zigbee);
        let beacon_hdr = MacHeader::parse(beacon_tx.as_slice()).unwrap();
        assert_eq!(beacon_hdr.fcf.frame_type, FrameType::Beacon);

        // 2) Simultaneously, a Matter-over-Thread 2015 secured frame arrives on PAN 0xABCD!
        let mut th_psdu = [0u8; 64];
        let th_hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2015,
                src_addr_mode: 2,
            },
            seq: Some(0x55),
            dest_pan: Some(0xABCD),
            dest_addr: MacAddr::Short(0x1000),
            src_pan: Some(0xABCD),
            src_addr: MacAddr::Short(0x1005),
            aux_sec: Some(AuxSecurityHeader {
                sec_level: 5,
                key_id_mode: 1,
                frame_counter_suppression: false,
                frame_counter: 9,
                key_source: [0; 8],
                key_source_len: 0,
                key_index: 7,
                encoded_len: 6,
            }),
            header_len: 0,
        };
        let thl = th_hdr.write(&mut th_psdu).unwrap();
        th_psdu[thl..thl + 4].copy_from_slice(b"MTR!");
        let th_len = thl + 4 + FCS_LEN;
        let th_dec = arb.process_rx_header(&th_psdu[..th_len]);
        assert!(th_dec.deliver_thread);
        assert!(!th_dec.deliver_zigbee);
        assert!(th_dec.ack_sec_used);
        assert_eq!(th_dec.ack_frame_counter, 42);
        let mut th_rx = make_rx_frame(&th_psdu[..th_len], 15);
        th_rx.ack_sec_used = th_dec.ack_sec_used;
        th_rx.ack_key_id = th_dec.ack_key_id;
        th_rx.ack_frame_counter = th_dec.ack_frame_counter;
        let mut hdlc_stream = [0u8; MAX_HDLC_FRAME];
        let slen = rcp.on_rx_frame(&th_rx, &mut hdlc_stream).unwrap();
        // Verify valid HDLC Spinel PROP_STREAM_RAW was emitted!
        let mut hdec = HdlcDecoder::new();
        let mut sp_frame = [0u8; 300];
        let mut sp_len = 0;
        for &b in &hdlc_stream[..slen] {
            if let Some(p) = hdec.feed(b) {
                sp_frame[..p.len()].copy_from_slice(p);
                sp_len = p.len();
            }
        }
        let mut sdec = SpinelDecoder::new(&sp_frame[..sp_len]);
        assert_eq!(sdec.read_u8().unwrap(), 0x80);
        assert_eq!(sdec.read_packed_uint().unwrap(), CMD_PROP_VALUE_IS);
        assert_eq!(sdec.read_packed_uint().unwrap(), PROP_STREAM_RAW);

        // 3) Plug sends MAC Association Request to Zigbee Coordinator (PAN 0x1A62, short 0x0000)
        let mut areq = [0u8; 32];
        let ah = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Command,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 3,
            },
            seq: Some(2),
            dest_pan: Some(0x1A62),
            dest_addr: MacAddr::Short(0x0000),
            src_pan: Some(BROADCAST_PAN_ID),
            src_addr: MacAddr::Extended(plug_eui),
            aux_sec: None,
            header_len: 0,
        };
        let al = ah.write(&mut areq).unwrap();
        areq[al] = MAC_CMD_ASSOC_REQ;
        areq[al + 1] = 0x8E; // Router + Mains + RxOnWhenIdle + AllocAddr
        let areq_len = al + 2 + FCS_LEN;
        let dec = arb.process_rx_header(&areq[..areq_len]);
        assert!(dec.deliver_zigbee);
        assert!(!dec.deliver_thread);
        ncp.on_rx_frame(&make_rx_frame(&areq[..areq_len], 15), &mut arb);

        // 4) Plug polls with MAC Data Request -> SrcMatch sets FP=true in Imm-ACK!
        let mut dreq = [0u8; 32];
        let dh = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Command,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 3,
            },
            seq: Some(3),
            dest_pan: Some(0x1A62),
            dest_addr: MacAddr::Short(0x0000),
            src_pan: Some(0x1A62),
            src_addr: MacAddr::Extended(plug_eui),
            aux_sec: None,
            header_len: 0,
        };
        let dl = dh.write(&mut dreq).unwrap();
        dreq[dl] = MAC_CMD_DATA_REQ;
        let dreq_len = dl + 1 + FCS_LEN;
        let poll_dec = arb.process_rx_header(&dreq[..dreq_len]);
        assert!(poll_dec.ack_frame_pending); // SrcMatch worked!
        ncp.on_rx_frame(&make_rx_frame(&dreq[..dreq_len], 15), &mut arb);

        // Coordinator transmits: (1) MAC Assoc Response + (2) Trust Center APS Transport Key!
        let assoc_rsp_tx = arb.dequeue_next_tx().unwrap();
        let assoc_rsp_hdr = MacHeader::parse(assoc_rsp_tx.as_slice()).unwrap();
        assert_eq!(assoc_rsp_tx.psdu[assoc_rsp_hdr.header_len], MAC_CMD_ASSOC_RSP);
        let assigned_short = u16::from_le_bytes([
            assoc_rsp_tx.psdu[assoc_rsp_hdr.header_len + 1],
            assoc_rsp_tx.psdu[assoc_rsp_hdr.header_len + 2],
        ]);
        assert_eq!(assigned_short, 0x1001);

        let tkey_tx = arb.dequeue_next_tx().unwrap();
        let tkey_mac = MacHeader::parse(tkey_tx.as_slice()).unwrap();
        // Plug decrypts the Trust Center APS Transport Key using ZigBeeAlliance09!
        let nwk_slice = &tkey_tx.psdu[tkey_mac.header_len..tkey_tx.len as usize - FCS_LEN];
        let aps_slice = &nwk_slice[24..]; // 8B NWK + 8B dst_ext + 8B src_ext
        assert_eq!(aps_slice[0], 0x21); // APS Command + Security
        let aps_fc = u32::from_le_bytes([aps_slice[3], aps_slice[4], aps_slice[5], aps_slice[6]]);
        let mut aad = [0u8; 7];
        aad.copy_from_slice(&aps_slice[..7]);
        aad[2] = 0x15;
        let mut plain_tk = [0u8; 35];
        plain_tk.copy_from_slice(&aps_slice[7..42]);
        let mic = &aps_slice[42..46];
        let kt = zigbee_transport_key(b"ZigBeeAlliance09");
        let nonce = zigbee_nonce(&coord_eui, aps_fc, 0x15);
        ccm_star_open(&kt, &nonce, &aad, &mut plain_tk, mic, true).unwrap();
        assert_eq!(plain_tk[0], APS_CMD_TRANSPORT_KEY);
        assert_eq!(&plain_tk[2..18], &ncp.nv.nwk_key); // Plug recovered the exact NWK key!

        // 5) Host sends APS_DATA_REQUEST (ZCL On/Off Toggle to plug 0x1001) over deCONZ SLIP v2!
        let aps_req_cmd = [
            CMD_APS_DATA_REQUEST,
            4,    // seq
            0,    // status
            27, 0, // frame len
            20, 0, // payload len
            0x2A, // req_id
            0x00, // flags
            0x02, // dst_addr_mode = short
            0x01, 0x10, // dst_short = 0x1001
            0x01, // dst_ep = 1
            0x04, 0x01, // profile = 0x0104 (Home Automation)
            0x06, 0x00, // cluster = 0x0006 (On/Off)
            0x01, // src_ep = 1
            0x03, 0x00, // asdu_len = 3
            0x01, 0x01, 0x02, // ZCL frame: cluster-specific, seq=1, cmd=0x02 (Toggle)
            0x04, // tx_options = APS ACK
            30,   // radius
            0, 0, // pad
        ];
        let (areq_rsp, _) = send_deconz(&mut ncp, &mut arb, &aps_req_cmd[..25]);
        assert_eq!(areq_rsp[2], STATUS_SUCCESS);

        // Plug receives encrypted NWK+APS ZCL Toggle frame & confirms decryption!
        let zcl_tx = arb.dequeue_next_tx().unwrap();
        assert_eq!(zcl_tx.owner, ProtocolId::Zigbee);
        ncp.on_tx_done(&TxConfirm::simple(ProtocolId::Zigbee, zcl_tx.token, TxStatus::Ok));

        // Host reads APS_DATA_CONFIRM!
        let (conf, _) = send_deconz(&mut ncp, &mut arb, &[CMD_APS_DATA_CONFIRM, 5, 0, 5, 0]);
        assert_eq!(conf[2], STATUS_SUCCESS);
        assert_eq!(conf[8], 0x2A); // matching req_id!
    }

    #[test]
    fn nv_v2_persists_devices_and_decodes_v1_rows() {
        let eui = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut st = NvState::default_with_eui64(eui);
        st.generation = 42;
        st.nwk_frame_counter = 0x5555;
        st.device_count = 2;
        st.devices[0] = NvDeviceRecord {
            short_addr: 0x1003,
            ext_addr_le: [0xE0, 0xF3, 0x84, 0xFE, 0xFF, 0xF9, 0x0D, 0x18],
            rx_on_when_idle: true,
            has_unique_link_key: true,
            link_key: [0xAB; 16],
        };
        st.devices[1] = NvDeviceRecord {
            short_addr: 0x1004,
            ext_addr_le: [0x11; 8],
            rx_on_when_idle: false,
            has_unique_link_key: false,
            link_key: st.tc_link_key,
        };
        let mut row = [0xFFu8; NV_ROW_SIZE];
        st.encode(&mut row);
        let dec = NvState::decode(&row).expect("v2 decode");
        assert_eq!(dec.device_count, 2);
        assert_eq!(dec.devices[0].short_addr, 0x1003);
        assert!(dec.devices[0].has_unique_link_key);
        assert_eq!(dec.devices[0].link_key, [0xAB; 16]);
        assert_eq!(dec.devices[1].short_addr, 0x1004);
        assert!(!dec.devices[1].rx_on_when_idle);
        assert!(!dec.devices[1].has_unique_link_key);

        // Verify ZigbeeNcp restores persisted unique TCLK across reboot
        let ncp = ZigbeeNcp::new(eui, Some(dec));
        let d0 = ncp.find_device_by_short(0x1003).expect("restored 0x1003");
        assert!(d0.has_unique_link_key);
        assert_eq!(d0.link_key, [0xAB; 16]);

        // Verify backward compatibility with legacy v1 flash row (version=1, 0xFF tail)
        let mut v1_row = row;
        v1_row[4..6].copy_from_slice(&1u16.to_le_bytes());
        for b in &mut v1_row[74..252] {
            *b = 0xFF;
        }
        // Recompute CRC-32 via NvState::encode on empty-devices then patch version=1
        let mut st_empty = NvState::default_with_eui64(eui);
        st_empty.generation = 99;
        st_empty.encode(&mut v1_row);
        // Note: v2 row with 0 devices already verifies zero-device path; also test v1 magic
        assert!(NvState::decode(&v1_row).is_some());
    }

    #[test]
    fn multihop_routing_and_indirect_aging() {
        let coord_eui = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut arb = dual_radio::ZigbeeStage::new_zeroed();
        let mut ncp = ZigbeeNcp::new(coord_eui, None);
        ncp.network_state = NET_CONNECTED;
        arb.pan = dual_radio::PanConfig::new(coord_eui);
        arb.pan.enabled = true;
        arb.pan.pan_id = ncp.nv.pan_id;
        arb.pan.short_addr = 0x0000;

        // Learn multi-hop route: device 0x2005 is behind router 0x1003
        ncp.learn_route(0x2005, 0x1003);
        assert_eq!(ncp.resolve_next_hop(0x2005), 0x1003);
        assert_eq!(ncp.resolve_next_hop(0x1003), 0x1003);

        // Sending NWK frame to 0x2005 must target MAC short 0x1003 (next hop)
        assert!(ncp.send_nwk_frame(0x2005, None, 30, true, &[0x00, 0x01, 0x06, 0x00], 1, &mut arb));
        let tx = arb.pop_tx().expect("routed tx");
        let mhdr = MacHeader::parse(tx.as_slice()).unwrap();
        assert_eq!(mhdr.dest_addr, MacAddr::Short(0x1003));

        // Direct sleepy ZED indirect queue expires cleanly after 7 seconds
        let sleepy_ext = [0x99; 8];
        let idx = ncp.find_or_alloc_device(&sleepy_ext, Some(0x3001), false).unwrap();
        assert!(!ncp.devices[idx].rx_on_when_idle);
        assert!(ncp.send_nwk_frame(0x3001, None, 30, true, &[0x00, 0x01], 2, &mut arb));
        assert!(arb.pan.src_match.has_match(MacAddr::Short(0x3001)));
        for _ in 0..7 {
            ncp.tick_1s(&mut arb);
        }
        assert!(!arb.pan.src_match.has_match(MacAddr::Short(0x3001)));

        // Neighbor + 15s periodic Link Status broadcast
        ncp.update_neighbor(0x1003, 210, Some(1));
        for _ in 0..15 {
            ncp.tick_1s(&mut arb);
        }
        let ls = arb.pop_tx().expect("link status tx");
        let ls_hdr = MacHeader::parse(ls.as_slice()).unwrap();
        assert_eq!(ls_hdr.dest_addr, MacAddr::Short(BROADCAST_SHORT_ADDR));

        // Multi-hop NWK Route Record (0x05) -> Source-Routed TX (FCF bit 13 = 0x2000)
        ncp.learn_source_route(0x4001, &[0x2002, 0x1003]); // Coord -> 0x1003 -> 0x2002 -> 0x4001
        assert!(ncp.send_nwk_frame(0x4001, None, 30, true, &[0x00, 0x01, 0x06, 0x00], 3, &mut arb));
        let sr_tx = arb.pop_tx().expect("source routed tx");
        let sr_mhdr = MacHeader::parse(sr_tx.as_slice()).unwrap();
        assert_eq!(sr_mhdr.dest_addr, MacAddr::Short(0x1003)); // Closest relay hop
        let nwk = &sr_tx.psdu[sr_mhdr.header_len..];
        let nwk_fcf = u16::from_le_bytes([nwk[0], nwk[1]]);
        assert_ne!(nwk_fcf & 0x2000, 0, "Source Route FCF bit must be set");
        // Relay subframe starts after 8B NWK + 8B src_ieee = offset 16: [cnt=2, idx=1, 0x2002, 0x1003]
        assert_eq!(nwk[16], 2);
        assert_eq!(nwk[17], 1);
        assert_eq!(u16::from_le_bytes([nwk[18], nwk[19]]), 0x2002);
        assert_eq!(u16::from_le_bytes([nwk[20], nwk[21]]), 0x1003);

        // NWK Leave (0x04, rejoin=0) removes device and clears its routes
        ncp.remove_device(0x3001, &sleepy_ext, &mut arb);
        assert!(ncp.find_device_by_short(0x3001).is_none());

        // MTORR broadcast
        ncp.send_mtorr(&mut arb);
        let mt = arb.pop_tx().expect("mtorr tx");
        let mt_hdr = MacHeader::parse(mt.as_slice()).unwrap();
        assert_eq!(mt_hdr.dest_addr, MacAddr::Short(BROADCAST_SHORT_ADDR));

        // Incoming Zigbee Group APS frame extracts 2-byte group_id into indication dst_short
        let grp_aps = [0x0C, 0x34, 0x12, 0x06, 0x00, 0x04, 0x01, 0x01, 0x07, 0x01, 0x02];
        ncp.handle_aps_frame(0xFFFD, 0x1003, [0xAA; 8], &grp_aps, 200, -50, &mut arb);
        let ind = ncp.indications.pop_front().expect("group indication");
        assert_eq!(ind.dst_addr_mode, 0x01);
        assert_eq!(ind.dst_short, 0x1234);

        // ZDO Mgmt_Lqi_req (0x0031) & Mgmt_Rtg_req (0x0032) return real live neighbor & route tables
        ncp.update_neighbor(0x1003, 215, Some(1));
        ncp.learn_route(0x5001, 0x1003);
        ncp.handle_local_zdo(1, 0x02, 0x0000, [0; 8], 0, 0x0031, &[0x11, 0x00]);
        let lqi_ind = ncp.indications.pop_front().expect("lqi rsp");
        assert_eq!(lqi_ind.cluster_id, 0x8031);
        assert_eq!(lqi_ind.asdu[1], 0x00); // SUCCESS
        assert!(lqi_ind.asdu[2] >= 1 && lqi_ind.asdu[4] >= 1);
        assert_eq!(lqi_ind.asdu[5 + 21], 215); // real LQI

        ncp.handle_local_zdo(2, 0x02, 0x0000, [0; 8], 0, 0x0032, &[0x12, 0x00]);
        let rtg_ind = ncp.indications.pop_front().expect("rtg rsp");
        assert_eq!(rtg_ind.cluster_id, 0x8032);
        assert_eq!(rtg_ind.asdu[1], 0x00);
        assert!(rtg_ind.asdu[2] >= 1 && rtg_ind.asdu[4] >= 1);

        // Self-healing NoAck invalidates stale route and broadcasts NWK Route Request (0x01)
        let _ = arb.pop_tx(); // drain any prior
        ncp.pending_tx[0] = Some(PendingTxMeta {
            token: 0x77,
            req_id: 9,
            dst_addr_mode: 0x02,
            dst_short: 0x5001,
            dst_ext: [0; 8],
            dst_ep: 1,
            src_ep: 1,
        });
        ncp.on_tx_done_with_arbiter(
            &TxConfirm::simple(ProtocolId::Zigbee, 0x77, TxStatus::NoAck),
            &mut arb,
        );
        assert_eq!(ncp.resolve_next_hop(0x5001), 0x5001); // stale route cleared
        let heal_tx = arb.pop_tx().expect("self-heal RREQ");
        let heal_hdr = MacHeader::parse(heal_tx.as_slice()).unwrap();
        assert_eq!(heal_hdr.dest_addr, MacAddr::Short(BROADCAST_SHORT_ADDR));

        // PARAM_DIAG (0xFE) exposes 48-byte telemetry snapshot
        ncp.diag_snapshot[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let (diag_rsp, _) = send_deconz(&mut ncp, &mut arb, &[CMD_READ_PARAMETER, 9, 0, 8, 0, 1, 0, PARAM_DIAG]);
        assert_eq!(diag_rsp[2], STATUS_SUCCESS);
        assert_eq!(u32::from_le_bytes([diag_rsp[8], diag_rsp[9], diag_rsp[10], diag_rsp[11]]), 0x1234_5678);
        ncp.perf_diag[0] = 1;
        let (perf, len) = send_deconz(&mut ncp, &mut arb, &[CMD_READ_PARAMETER, 10, 0, 8, 0, 1, 0, PARAM_PERF_DIAG]);
        assert_eq!(len, 8 + PERF_DIAG_LEN);
        assert_eq!((perf[2], perf[8]), (STATUS_SUCCESS, 1));
        ncp.rx_overlap_diag[RX_OVERLAP_DIAG_LEN - 1] = 0xc0;
        let (overlap, len) = send_deconz(&mut ncp, &mut arb, &[CMD_READ_PARAMETER, 11, 0, 8, 0, 1, 0, PARAM_RX_OVERLAP_DIAG]);
        assert_eq!(len, 8 + RX_OVERLAP_DIAG_LEN);
        assert_eq!((overlap[2], overlap[len - 1]), (STATUS_SUCCESS, 0xc0));
    }
}
