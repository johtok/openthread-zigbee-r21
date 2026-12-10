#![no_std]

//! Pure-Rust OpenThread Spinel Radio Co-Processor (RCP) engine over HDLC-Lite.
//!
//! Plugs directly into `otbr-agent` (Matter-over-Thread) on USB CDC 1 while sharing
//! the physical AT86RF233 radio via `dual_radio::DualRadioArbiter`.

pub mod codec;
pub mod hdlc;

use codec::{SpinelDecoder, SpinelEncoder};
use dual_radio::{
    DualRadioArbiter, MacKeySet, ProtocolId, RxFrame, TxConfirm, TxRequest, TxStatus, MAX_CHANNEL,
    MIN_CHANNEL,
};
use hdlc::{encode_hdlc, HdlcDecoder, MAX_HDLC_FRAME, MAX_SPINEL_FRAME};
use ieee802154_mac::{
    ieee802154_fcs, secure_ieee802154_frame, secure_ieee802154_frame_with_key, MacHeader, FCS_LEN,
    MAX_PSDU_LEN,
};

// Spinel protocol & API versions (matching OpenThread Spinel RCP v4.3 / API v9)
pub const SPINEL_PROTOCOL_VERSION_MAJOR: u32 = 4;
pub const SPINEL_PROTOCOL_VERSION_MINOR: u32 = 3;
pub const SPINEL_RCP_API_VERSION: u32 = 9;
pub const SPINEL_MIN_HOST_API_VERSION: u32 = 4;
pub const SPINEL_PROTOCOL_TYPE_THREAD: u32 = 3;

pub const SPINEL_HEADER_FLAG: u8 = 0x80;
pub const SPINEL_HEADER_TID_MASK: u8 = 0x0F;

// Commands
pub const CMD_NOOP: u32 = 0;
pub const CMD_RESET: u32 = 1;
pub const CMD_PROP_VALUE_GET: u32 = 2;
pub const CMD_PROP_VALUE_SET: u32 = 3;
pub const CMD_PROP_VALUE_INSERT: u32 = 4;
pub const CMD_PROP_VALUE_REMOVE: u32 = 5;
pub const CMD_PROP_VALUE_IS: u32 = 6;
pub const CMD_PROP_VALUE_INSERTED: u32 = 7;
pub const CMD_PROP_VALUE_REMOVED: u32 = 8;

// Status codes
pub const STATUS_OK: u32 = 0;
pub const STATUS_FAILURE: u32 = 1;
pub const STATUS_UNIMPLEMENTED: u32 = 2;
pub const STATUS_INVALID_ARGUMENT: u32 = 3;
pub const STATUS_INVALID_STATE: u32 = 4;
pub const STATUS_INVALID_COMMAND: u32 = 5;
pub const STATUS_PARSE_ERROR: u32 = 9;
pub const STATUS_NOMEM: u32 = 11;
pub const STATUS_BUSY: u32 = 12;
pub const STATUS_PROP_NOT_FOUND: u32 = 13;
pub const STATUS_NO_ACK: u32 = 17;
pub const STATUS_CCA_FAILURE: u32 = 18;
pub const STATUS_ITEM_NOT_FOUND: u32 = 20;
pub const STATUS_RESET_POWER_ON: u32 = 112;
pub const STATUS_RESET_SOFTWARE: u32 = 114;

// Capabilities
pub const CAP_CONFIG_RADIO: u32 = 34;
pub const CAP_802_15_4_2003: u32 = 16;
pub const CAP_802_15_4_2006: u32 = 17;
pub const CAP_802_15_4_2011: u32 = 18;
pub const CAP_802_15_4_2450MHZ_OQPSK: u32 = 24;
pub const CAP_MAC_RAW: u32 = 513;

// otRadioCaps bitmask (for SPINEL_PROP_RADIO_CAPS)
pub const OT_RADIO_CAPS_ACK_TIMEOUT: u32 = 1 << 0;
pub const OT_RADIO_CAPS_ENERGY_SCAN: u32 = 1 << 1;
pub const OT_RADIO_CAPS_TRANSMIT_RETRIES: u32 = 1 << 2;
pub const OT_RADIO_CAPS_CSMA_BACKOFF: u32 = 1 << 3;
pub const OT_RADIO_CAPS_SLEEP_TO_TX: u32 = 1 << 4;
pub const OT_RADIO_CAPS_TRANSMIT_SEC: u32 = 1 << 5;
pub const OT_RADIO_CAPS_TRANSMIT_TIMING: u32 = 1 << 6;

// Properties
pub const PROP_LAST_STATUS: u32 = 0;
pub const PROP_PROTOCOL_VERSION: u32 = 1;
pub const PROP_NCP_VERSION: u32 = 2;
pub const PROP_INTERFACE_TYPE: u32 = 3;
pub const PROP_CAPS: u32 = 5;
pub const PROP_HWADDR: u32 = 8;

pub const PROP_PHY_ENABLED: u32 = 0x20;
pub const PROP_PHY_CHAN: u32 = 0x21;
pub const PROP_PHY_CHAN_SUPPORTED: u32 = 0x22;
pub const PROP_PHY_CCA_THRESHOLD: u32 = 0x24;
pub const PROP_PHY_TX_POWER: u32 = 0x25;
pub const PROP_PHY_RSSI: u32 = 0x26;
pub const PROP_PHY_RX_SENSITIVITY: u32 = 0x27;
pub const PROP_PHY_CHAN_PREFERRED: u32 = 0x29;
pub const PROP_PHY_FEM_LNA_GAIN: u32 = 0x2A;

pub const PROP_MAC_SCAN_STATE: u32 = 0x30;
pub const PROP_MAC_SCAN_MASK: u32 = 0x31;
pub const PROP_MAC_SCAN_PERIOD: u32 = 0x32;
pub const PROP_MAC_15_4_LADDR: u32 = 0x34;
pub const PROP_MAC_15_4_SADDR: u32 = 0x35;
pub const PROP_MAC_15_4_PANID: u32 = 0x36;
pub const PROP_MAC_RAW_STREAM_ENABLED: u32 = 0x37;
pub const PROP_MAC_PROMISCUOUS_MODE: u32 = 0x38;
pub const PROP_MAC_ENERGY_SCAN_RESULT: u32 = 0x39;

pub const PROP_STREAM_RAW: u32 = 0x71;

pub const PROP_RCP_API_VERSION: u32 = 0xB0;
pub const PROP_RCP_MIN_HOST_API_VERSION: u32 = 0xB1;

pub const PROP_RCP_MAC_KEY: u32 = 0x800;
pub const PROP_RCP_MAC_FRAME_COUNTER: u32 = 0x801;
pub const PROP_RCP_TIMESTAMP: u32 = 0x802;
pub const PROP_RCP_ENH_ACK_PROBING: u32 = 0x803;
pub const PROP_RCP_CSL_ACCURACY: u32 = 0x804;
pub const PROP_RCP_CSL_UNCERTAINTY: u32 = 0x805;
/// Vendor diagnostic telemetry blob (12 x u32 LE = 48 B: IRQ/WFI/ZLP/stack/radio counters).
pub const PROP_VENDOR_DIAG: u32 = 0x3C00;

/// Crystal-locked DFLL48M clock accuracy (ppm) & scheduling uncertainty (10 us units) for Thread CSL.
pub const CONBEE2_CSL_ACCURACY_PPM: u8 = 40;
pub const CONBEE2_CSL_UNCERTAINTY_10US: u8 = 20;

pub const PROP_RADIO_CAPS: u32 = 0x120B;

pub const PROP_MAC_SRC_MATCH_ENABLED: u32 = 0x1303;
pub const PROP_MAC_SRC_MATCH_SHORT_ADDRESSES: u32 = 0x1304;
pub const PROP_MAC_SRC_MATCH_EXTENDED_ADDRESSES: u32 = 0x1305;

pub const MD_FLAG_ACKED_FP: u16 = 0x0010;
pub const MD_FLAG_ACKED_SEC: u16 = 0x0020;

pub const SCAN_STATE_IDLE: u8 = 0;
pub const SCAN_STATE_ENERGY: u8 = 2;

pub const NCP_VERSION_STR: &str = "ConBee2-DualProto-Rust/0.1.0; Thread-RCP; SAMR21E18A";

/// Actions requested by `SpinelRcp` for the firmware/harness to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingEnergyScan {
    pub channel: u8,
    pub duration_ms: u16,
}

#[derive(Debug, Clone, Copy)]
struct ActiveTxMeta {
    tid: u8,
    header_updated: bool,
    security_enabled: bool,
    key_id: u8,
    frame_counter: u32,
}

/// Only the radio-owned scalars required by Spinel GET. Encoding never needs the arbiter.
#[derive(Default)]
pub struct RadioProperties {
    enabled: bool,
    channel: u8,
    tx_power_dbm: i8,
    ext_addr_le: [u8; 8],
    short_addr: u16,
    pan_id: u16,
    promiscuous: bool,
    src_match_enabled: bool,
}

impl From<&DualRadioArbiter> for RadioProperties {
    fn from(arb: &DualRadioArbiter) -> Self {
        let t = &arb.thread;
        Self {
            enabled: t.enabled, channel: t.requested_channel, tx_power_dbm: arb.tx_power_dbm,
            ext_addr_le: t.ext_addr_le, short_addr: t.short_addr, pan_id: t.pan_id,
            promiscuous: t.promiscuous, src_match_enabled: t.src_match.enabled,
        }
    }
}

/// Opaque metadata returned by `prepare_stream_raw_tx` and passed to `commit_stream_raw_tx`.
#[derive(Debug, Clone, Copy)]
pub struct ActiveTxPrepare {
    meta: ActiveTxMeta,
}

/// Pure-Rust OpenThread Spinel RCP protocol state machine.
pub struct SpinelRcp {
    decoder: HdlcDecoder,
    hw_addr_be: [u8; 8],
    raw_stream_enabled: bool,
    cca_threshold_dbm: i8,
    last_rssi_dbm: i8,
    scan_channel: u8,
    scan_period_ms: u16,
    scan_state: u8,
    active_tx_valid: bool,
    active_tx: ActiveTxMeta,
    pub pending_energy_scan: Option<PendingEnergyScan>,
    /// Reusable encode buffer so `on_rx_frame` / `on_tx_done` avoid 300 B stack zeroing per packet.
    raw_scratch: [u8; MAX_SPINEL_FRAME],
    /// Optional 48-byte live diagnostic snapshot refreshed by firmware for `PROP_VENDOR_DIAG`.
    pub diag_snapshot: [u8; 48],
}

fn reverse_eui64(a: [u8; 8]) -> [u8; 8] {
    [a[7], a[6], a[5], a[4], a[3], a[2], a[1], a[0]]
}

impl SpinelRcp {
    /// All-zero `.bss` constructor; call `init_eui64()` at boot before use.
    pub const fn new_zeroed() -> Self {
        Self {
            decoder: HdlcDecoder::new(),
            hw_addr_be: [0; 8],
            raw_stream_enabled: false,
            cca_threshold_dbm: 0,
            last_rssi_dbm: 0,
            scan_channel: 0,
            scan_period_ms: 0,
            scan_state: SCAN_STATE_IDLE,
            active_tx_valid: false,
            active_tx: ActiveTxMeta {
                tid: 0,
                header_updated: false,
                security_enabled: false,
                key_id: 0,
                frame_counter: 0,
            },
            pending_energy_scan: None,
            raw_scratch: [0u8; MAX_SPINEL_FRAME],
            diag_snapshot: [0u8; 48],
        }
    }

    pub const fn new_const() -> Self {
        Self {
            decoder: HdlcDecoder::new(),
            hw_addr_be: [0; 8],
            raw_stream_enabled: false,
            cca_threshold_dbm: -75,
            last_rssi_dbm: -94,
            scan_channel: 15,
            scan_period_ms: 50,
            scan_state: SCAN_STATE_IDLE,
            active_tx_valid: false,
            active_tx: ActiveTxMeta {
                tid: 0,
                header_updated: false,
                security_enabled: false,
                key_id: 0,
                frame_counter: 0,
            },
            pending_energy_scan: None,
            raw_scratch: [0u8; MAX_SPINEL_FRAME],
            diag_snapshot: [0u8; 48],
        }
    }

    pub fn init_eui64(&mut self, eui64_le: [u8; 8]) {
        if self.scan_channel == 0 {
            self.cca_threshold_dbm = -75;
            self.last_rssi_dbm = -94;
            self.scan_channel = 15;
            self.scan_period_ms = 50;
        }
        self.hw_addr_be = reverse_eui64(eui64_le);
    }

    /// Create a new Spinel RCP with factory EUI-64 (wire LE order; Spinel exposes BE order).
    pub fn new(eui64_le: [u8; 8]) -> Self {
        let mut s = Self::new_const();
        s.init_eui64(eui64_le);
        s
    }

    pub fn set_last_rssi(&mut self, rssi: i8) {
        self.last_rssi_dbm = rssi;
    }

    /// Encode an unsolicited `LAST_STATUS = RESET_POWER_ON` / `RESET_SOFTWARE` frame into `hdlc_out`.
    pub fn encode_reset_indication(
        &self,
        tid: u8,
        software: bool,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> usize {
        let mut raw = [0u8; 32];
        let mut enc = SpinelEncoder::new(&mut raw);
        let _ = enc.write_u8(SPINEL_HEADER_FLAG | (tid & SPINEL_HEADER_TID_MASK));
        let _ = enc.write_packed_uint(CMD_PROP_VALUE_IS);
        let _ = enc.write_packed_uint(PROP_LAST_STATUS);
        let _ = enc.write_packed_uint(if software {
            STATUS_RESET_SOFTWARE
        } else {
            STATUS_RESET_POWER_ON
        });
        encode_hdlc(enc.finish(), hdlc_out).unwrap_or(0)
    }

    /// Feed one incoming serial byte from USB CDC 1 into the HDLC decoder only (zero stack buffers,
    /// no radio arbiter lock needed). When a complete frame arrives, copies it into `frame_out` and
    /// returns `Some(len)`.
    #[inline]
    pub fn decode_byte(&mut self, byte: u8, frame_out: &mut [u8; MAX_SPINEL_FRAME]) -> Option<usize> {
        let decoded = self.decoder.feed(byte)?;
        let n = decoded.len();
        frame_out[..n].copy_from_slice(decoded);
        Some(n)
    }

    /// Returns true if a decoded Spinel frame is `CMD_PROP_VALUE_SET(PROP_STREAM_RAW)` so the
    /// firmware can run AES-128-CCM* TX encryption with radio IRQs enabled.
    pub fn is_stream_raw_tx(frame: &[u8]) -> bool {
        let mut dec = SpinelDecoder::new(frame);
        if dec.read_u8().is_err() {
            return false;
        }
        matches!(
            (dec.read_packed_uint(), dec.read_packed_uint()),
            (Ok(CMD_PROP_VALUE_SET), Ok(PROP_STREAM_RAW))
        )
    }

    /// Prepare & encrypt a `PROP_STREAM_RAW` TX frame OUTSIDE any interrupt-masked critical section.
    /// Returns `Ok((req, new_mac_fc))` ready to enqueue into `arbiter`, or `Err(Some(hdlc_reply_len))`
    /// if an immediate Spinel status error should be sent back to the host.
    pub fn prepare_stream_raw_tx(
        &mut self,
        frame: &[u8],
        thread_enabled: bool,
        mac_keys: &MacKeySet,
        ext_addr_le: [u8; 8],
        cur_mac_fc: u32,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Result<(TxRequest, Option<u32>, ActiveTxPrepare), Option<usize>> {
        let mut dec = SpinelDecoder::new(frame);
        let header = dec.read_u8().map_err(|_| None)?;
        let tid = header & SPINEL_HEADER_TID_MASK;
        let _cmd = dec.read_packed_uint().map_err(|_| None)?;
        let _prop = dec.read_packed_uint().map_err(|_| None)?;

        if !self.raw_stream_enabled || !thread_enabled {
            return Err(self.finish_status(tid, STATUS_INVALID_STATE, hdlc_out));
        }
        if self.active_tx_valid {
            return Err(self.finish_status(tid, STATUS_BUSY, hdlc_out));
        }

        let psdu = dec
            .read_data_with_len()
            .map_err(|_| self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out))?;
        if psdu.len() < 3 || psdu.len() > MAX_PSDU_LEN {
            return Err(self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out));
        }
        let channel = dec
            .read_u8()
            .map_err(|_| self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out))?;

        let max_csma = dec.read_u8().unwrap_or(4);
        let max_retries = dec.read_u8().unwrap_or(3);
        let csma_enable = dec.read_bool().unwrap_or(true);
        let mut is_header_updated = dec.read_bool().unwrap_or(false);
        let _is_a_retx = dec.read_bool().unwrap_or(false);
        let is_security_processed = dec.read_bool().unwrap_or(false);
        let tx_delay_us = dec.read_u32().unwrap_or(0);
        let tx_delay_base_time_us = dec.read_u32().unwrap_or(0);

        let mut req = TxRequest::new(ProtocolId::Thread, tid, psdu, channel)
            .map_err(|_| self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out))?;
        req.csma_enable = csma_enable;
        req.max_csma_backoffs = max_csma;
        req.max_frame_retries = max_retries;
        req.is_header_updated = is_header_updated;
        req.is_security_processed = is_security_processed;
        req.tx_delay_us = tx_delay_us;
        req.tx_delay_base_time_us = tx_delay_base_time_us;

        let mut security_enabled = false;
        let mut used_key_id = 0u8;
        let mut used_fc = 0u32;
        let mut new_mac_fc = None;

        // OT_RADIO_CAPS_TRANSMIT_SEC: populate key_id + frame_counter and encrypt with IRQs enabled!
        if let Ok(hdr) = MacHeader::parse(&req.psdu[..req.len as usize]) {
            if let Some(aux) = hdr.aux_sec {
                security_enabled = true;
                if !is_security_processed && aux.key_id_mode == 1 && mac_keys.valid {
                    let key_id = mac_keys.current_key_id;
                    let fc = cur_mac_fc;
                    new_mac_fc = Some(fc.wrapping_add(1));

                    let aux_offset = hdr.header_len - aux.encoded_len;
                    if !aux.frame_counter_suppression && aux_offset + 6 <= req.len as usize {
                        req.psdu[aux_offset + 1..aux_offset + 5].copy_from_slice(&fc.to_le_bytes());
                        req.psdu[aux_offset + 5] = key_id;
                    }

                    let mic_len = aux.mic_len();
                    let body_len = (req.len as usize).saturating_sub(FCS_LEN);
                    if body_len >= hdr.header_len + mic_len {
                        let payload_len = body_len - hdr.header_len - mic_len;
                        let sec_ok = if mac_keys.curr_ek_valid {
                            secure_ieee802154_frame_with_key(
                                &mut req.psdu[..body_len],
                                hdr.header_len,
                                payload_len,
                                &mac_keys.curr_ek,
                                &ext_addr_le,
                                fc,
                                aux.sec_level,
                            )
                            .is_ok()
                        } else {
                            secure_ieee802154_frame(
                                &mut req.psdu[..body_len],
                                hdr.header_len,
                                payload_len,
                                &mac_keys.curr_key,
                                &ext_addr_le,
                                fc,
                                aux.sec_level,
                            )
                            .is_ok()
                        };
                        if sec_ok {
                            let fcs = ieee802154_fcs(&req.psdu[..body_len]);
                            req.psdu[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
                            is_header_updated = true;
                            req.is_header_updated = true;
                            req.is_security_processed = true;
                            used_key_id = key_id;
                            used_fc = fc;
                        }
                    }
                } else {
                    used_key_id = aux.key_index;
                    used_fc = aux.frame_counter;
                }
            }
        }

        let prep = ActiveTxPrepare {
            meta: ActiveTxMeta {
                tid,
                header_updated: is_header_updated,
                security_enabled,
                key_id: used_key_id,
                frame_counter: used_fc,
            },
        };
        Ok((req, new_mac_fc, prep))
    }

    /// Commit a prepared `PROP_STREAM_RAW` TX after `arbiter.enqueue_tx(req)` succeeds, or encode
    /// `STATUS_NOMEM` if the radio TX queue was full.
    pub fn commit_stream_raw_tx(
        &mut self,
        prep: ActiveTxPrepare,
        enqueued: bool,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        if enqueued {
            self.active_tx = prep.meta;
            self.active_tx_valid = true;
            None
        } else {
            self.finish_status(prep.meta.tid, STATUS_NOMEM, hdlc_out)
        }
    }

    /// Feed one incoming serial byte from USB CDC 1.
    /// If a complete Spinel command was decoded and generated an immediate HDLC reply,
    /// writes the reply to `hdlc_out` and returns `Some(reply_len)`.
    #[inline]
    pub fn feed_byte(
        &mut self,
        byte: u8,
        arbiter: &mut DualRadioArbiter,
        now_us: u64,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        if self.decoder.feed(byte).is_none() {
            return None;
        }
        self.dispatch_decoded_frame(arbiter, now_us, hdlc_out)
    }

    #[inline(never)]
    fn dispatch_decoded_frame(
        &mut self,
        arbiter: &mut DualRadioArbiter,
        now_us: u64,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        let mut frame_copy = [0u8; MAX_SPINEL_FRAME];
        let decoded = self.decoder.last_valid_frame()?;
        let frame_len = decoded.len();
        frame_copy[..frame_len].copy_from_slice(decoded);
        self.handle_spinel_frame(&frame_copy[..frame_len], arbiter, now_us, hdlc_out)
    }

    pub fn get_request(frame: &[u8]) -> Option<(u8, u32)> {
        let mut dec = SpinelDecoder::new(frame);
        let tid = dec.read_u8().ok()? & SPINEL_HEADER_TID_MASK;
        if dec.read_packed_uint().ok()? != CMD_PROP_VALUE_GET { return None; }
        Some((tid, dec.read_packed_uint().ok()?))
    }

    pub fn get_needs_radio(prop: u32) -> bool {
        matches!(prop, PROP_PHY_ENABLED | PROP_PHY_CHAN | PROP_PHY_TX_POWER | PROP_MAC_15_4_LADDR
            | PROP_MAC_15_4_SADDR | PROP_MAC_15_4_PANID | PROP_MAC_PROMISCUOUS_MODE | PROP_MAC_SRC_MATCH_ENABLED)
    }

    pub fn reply_get(&self, tid: u8, prop: u32, radio: RadioProperties, now_us: u64, out: &mut [u8; MAX_HDLC_FRAME]) -> Option<usize> {
        let mut resp = [0; MAX_SPINEL_FRAME];
        let n = self.handle_prop_get(tid, prop, radio, now_us, &mut resp);
        encode_hdlc(&resp[..n], out)
    }

    /// Check for a MAC-key SET and prepare expanded AES keys without radio ownership.
    pub fn prepare_mac_key_update(frame: &[u8]) -> Option<(u8, Result<MacKeySet, u32>)> {
        let mut dec = SpinelDecoder::new(frame);
        let tid = dec.read_u8().ok()? & SPINEL_HEADER_TID_MASK;
        if dec.read_packed_uint().ok()? != CMD_PROP_VALUE_SET || dec.read_packed_uint().ok()? != PROP_RCP_MAC_KEY {
            return None;
        }
        Some((tid, Self::decode_mac_keys(&mut dec)))
    }

    /// Handle a decoded (non-HDLC) Spinel command frame.
    pub fn handle_spinel_frame(
        &mut self,
        frame: &[u8],
        arbiter: &mut DualRadioArbiter,
        now_us: u64,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        let mut dec = SpinelDecoder::new(frame);
        let header = dec.read_u8().ok()?;
        let tid = header & SPINEL_HEADER_TID_MASK;
        let cmd = dec.read_packed_uint().ok()?;

        let mut resp_buf = [0u8; MAX_SPINEL_FRAME];
        let resp_len = match cmd {
            CMD_NOOP => {
                self.encode_last_status(&mut resp_buf, tid, STATUS_OK)
            }
            CMD_RESET => {
                arbiter.thread.enabled = false;
                arbiter.thread.promiscuous = false;
                arbiter.thread.src_match.clear_short();
                arbiter.thread.src_match.clear_ext();
                arbiter.thread.src_match.enabled = false;
                arbiter.thread.link_metrics.clear();
                arbiter.clear_tx_queue(ProtocolId::Thread);
                self.raw_stream_enabled = false;
                self.active_tx_valid = false;
                self.scan_state = SCAN_STATE_IDLE;
                return Some(self.encode_reset_indication(0, true, hdlc_out));
            }
            CMD_PROP_VALUE_GET => {
                let prop = match dec.read_packed_uint() {
                    Ok(p) => p,
                    Err(_) => return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out),
                };
                let radio = if Self::get_needs_radio(prop) { RadioProperties::from(&*arbiter) } else { RadioProperties::default() };
                self.handle_prop_get(tid, prop, radio, now_us, &mut resp_buf)
            }
            CMD_PROP_VALUE_SET => {
                let prop = match dec.read_packed_uint() {
                    Ok(p) => p,
                    Err(_) => return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out),
                };
                if prop == PROP_STREAM_RAW {
                    return self.handle_stream_raw_tx(tid, &mut dec, arbiter, hdlc_out);
                }
                self.handle_prop_set(tid, prop, &mut dec, arbiter, &mut resp_buf)
            }
            CMD_PROP_VALUE_INSERT => {
                let prop = match dec.read_packed_uint() {
                    Ok(p) => p,
                    Err(_) => return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out),
                };
                self.handle_prop_insert(tid, prop, &mut dec, arbiter, &mut resp_buf)
            }
            CMD_PROP_VALUE_REMOVE => {
                let prop = match dec.read_packed_uint() {
                    Ok(p) => p,
                    Err(_) => return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out),
                };
                self.handle_prop_remove(tid, prop, &mut dec, arbiter, &mut resp_buf)
            }
            _ => self.encode_last_status(&mut resp_buf, tid, STATUS_INVALID_COMMAND),
        };

        if resp_len == 0 {
            return None;
        }
        encode_hdlc(&resp_buf[..resp_len], hdlc_out)
    }

    pub fn finish_status(
        &self,
        tid: u8,
        status: u32,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        let mut resp = [0u8; 32];
        let n = self.encode_last_status(&mut resp, tid, status);
        encode_hdlc(&resp[..n], hdlc_out)
    }

    fn encode_last_status(&self, buf: &mut [u8], tid: u8, status: u32) -> usize {
        let mut enc = SpinelEncoder::new(buf);
        let _ = enc.write_u8(SPINEL_HEADER_FLAG | (tid & SPINEL_HEADER_TID_MASK));
        let _ = enc.write_packed_uint(CMD_PROP_VALUE_IS);
        let _ = enc.write_packed_uint(PROP_LAST_STATUS);
        let _ = enc.write_packed_uint(status);
        enc.len()
    }

    fn begin_prop_is<'a>(
        buf: &'a mut [u8],
        tid: u8,
        cmd: u32,
        prop: u32,
    ) -> SpinelEncoder<'a> {
        let mut enc = SpinelEncoder::new(buf);
        let _ = enc.write_u8(SPINEL_HEADER_FLAG | (tid & SPINEL_HEADER_TID_MASK));
        let _ = enc.write_packed_uint(cmd);
        let _ = enc.write_packed_uint(prop);
        enc
    }

    fn handle_prop_get(
        &self,
        tid: u8,
        prop: u32,
        radio: RadioProperties,
        now_us: u64,
        resp_buf: &mut [u8; MAX_SPINEL_FRAME],
    ) -> usize {
        let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
        match prop {
            PROP_PROTOCOL_VERSION => {
                let _ = enc.write_packed_uint(SPINEL_PROTOCOL_VERSION_MAJOR);
                let _ = enc.write_packed_uint(SPINEL_PROTOCOL_VERSION_MINOR);
            }
            PROP_NCP_VERSION => {
                let _ = enc.write_utf8(NCP_VERSION_STR);
            }
            PROP_INTERFACE_TYPE => {
                let _ = enc.write_packed_uint(SPINEL_PROTOCOL_TYPE_THREAD);
            }
            PROP_CAPS => {
                for cap in [
                    CAP_CONFIG_RADIO,
                    CAP_MAC_RAW,
                    CAP_802_15_4_2003,
                    CAP_802_15_4_2006,
                    CAP_802_15_4_2011,
                    CAP_802_15_4_2450MHZ_OQPSK,
                ] {
                    let _ = enc.write_packed_uint(cap);
                }
            }
            PROP_HWADDR => {
                let _ = enc.write_bytes(&self.hw_addr_be);
            }
            PROP_RCP_API_VERSION => {
                let _ = enc.write_packed_uint(SPINEL_RCP_API_VERSION);
            }
            PROP_RCP_MIN_HOST_API_VERSION => {
                let _ = enc.write_packed_uint(SPINEL_MIN_HOST_API_VERSION);
            }
            PROP_RADIO_CAPS => {
                let caps = OT_RADIO_CAPS_ACK_TIMEOUT
                    | OT_RADIO_CAPS_ENERGY_SCAN
                    | OT_RADIO_CAPS_TRANSMIT_RETRIES
                    | OT_RADIO_CAPS_CSMA_BACKOFF
                    | OT_RADIO_CAPS_SLEEP_TO_TX
                    | OT_RADIO_CAPS_TRANSMIT_SEC
                    | OT_RADIO_CAPS_TRANSMIT_TIMING;
                let _ = enc.write_packed_uint(caps);
            }
            PROP_PHY_ENABLED => {
                let _ = enc.write_bool(radio.enabled);
            }
            PROP_PHY_CHAN => {
                let _ = enc.write_u8(radio.channel);
            }
            PROP_PHY_CHAN_SUPPORTED | PROP_PHY_CHAN_PREFERRED => {
                for ch in MIN_CHANNEL..=MAX_CHANNEL {
                    let _ = enc.write_u8(ch);
                }
            }
            PROP_PHY_CCA_THRESHOLD => {
                let _ = enc.write_i8(self.cca_threshold_dbm);
            }
            PROP_PHY_TX_POWER => {
                let _ = enc.write_i8(radio.tx_power_dbm);
            }
            PROP_PHY_RSSI => {
                let _ = enc.write_i8(self.last_rssi_dbm);
            }
            PROP_PHY_RX_SENSITIVITY => {
                let _ = enc.write_i8(-100);
            }
            PROP_PHY_FEM_LNA_GAIN => {
                let _ = enc.write_i8(0);
            }
            PROP_MAC_15_4_LADDR => {
                let be = reverse_eui64(radio.ext_addr_le);
                let _ = enc.write_bytes(&be);
            }
            PROP_MAC_15_4_SADDR => {
                let _ = enc.write_u16(radio.short_addr);
            }
            PROP_MAC_15_4_PANID => {
                let _ = enc.write_u16(radio.pan_id);
            }
            PROP_MAC_RAW_STREAM_ENABLED => {
                let _ = enc.write_bool(self.raw_stream_enabled);
            }
            PROP_MAC_PROMISCUOUS_MODE => {
                let _ = enc.write_u8(if radio.promiscuous { 2 } else { 0 });
            }
            PROP_MAC_SCAN_STATE => {
                let _ = enc.write_u8(self.scan_state);
            }
            PROP_MAC_SRC_MATCH_ENABLED => {
                let _ = enc.write_bool(radio.src_match_enabled);
            }
            PROP_RCP_TIMESTAMP => {
                let _ = enc.write_u64(now_us);
            }
            PROP_RCP_CSL_ACCURACY => {
                let _ = enc.write_u8(CONBEE2_CSL_ACCURACY_PPM);
            }
            PROP_RCP_CSL_UNCERTAINTY => {
                let _ = enc.write_u8(CONBEE2_CSL_UNCERTAINTY_10US);
            }
            PROP_VENDOR_DIAG => {
                let _ = enc.write_bytes(&self.diag_snapshot);
            }
            _ => {
                return self.encode_last_status(resp_buf, tid, STATUS_PROP_NOT_FOUND);
            }
        }
        enc.len()
    }

    fn handle_prop_set(
        &mut self,
        tid: u8,
        prop: u32,
        dec: &mut SpinelDecoder<'_>,
        arbiter: &mut DualRadioArbiter,
        resp_buf: &mut [u8; MAX_SPINEL_FRAME],
    ) -> usize {
        match prop {
            PROP_PHY_ENABLED => {
                let Ok(en) = dec.read_bool() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.enabled = en;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_bool(en);
                enc.len()
            }
            PROP_PHY_CHAN => {
                let Ok(ch) = dec.read_u8() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                if !arbiter.set_channel(ProtocolId::Thread, ch) {
                    return self.encode_last_status(resp_buf, tid, STATUS_INVALID_ARGUMENT);
                }
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u8(ch);
                enc.len()
            }
            PROP_PHY_TX_POWER => {
                let Ok(pwr) = dec.read_i8() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.tx_power_dbm = pwr;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_i8(pwr);
                enc.len()
            }
            PROP_PHY_CCA_THRESHOLD => {
                let Ok(th) = dec.read_i8() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                self.cca_threshold_dbm = th;
                arbiter.cca_threshold_dbm = th;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_i8(th);
                enc.len()
            }
            PROP_MAC_15_4_LADDR => {
                let Ok(be) = dec.read_eui64() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.ext_addr_le = reverse_eui64(be);
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_bytes(&be);
                enc.len()
            }
            PROP_MAC_15_4_SADDR => {
                let Ok(addr) = dec.read_u16() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.short_addr = addr;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u16(addr);
                enc.len()
            }
            PROP_MAC_15_4_PANID => {
                let Ok(pan) = dec.read_u16() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.pan_id = pan;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u16(pan);
                enc.len()
            }
            PROP_MAC_RAW_STREAM_ENABLED => {
                let Ok(en) = dec.read_bool() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                self.raw_stream_enabled = en;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_bool(en);
                enc.len()
            }
            PROP_MAC_PROMISCUOUS_MODE => {
                let Ok(mode) = dec.read_u8() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.promiscuous = mode != 0;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u8(mode);
                enc.len()
            }
            PROP_MAC_SRC_MATCH_ENABLED => {
                let Ok(en) = dec.read_bool() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                arbiter.thread.src_match.enabled = en;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_bool(en);
                enc.len()
            }
            PROP_MAC_SRC_MATCH_SHORT_ADDRESSES => {
                arbiter.thread.src_match.clear_short();
                while dec.remaining() >= 2 {
                    if let Ok(a) = dec.read_u16() {
                        arbiter.thread.src_match.add_short(a);
                    }
                }
                self.encode_last_status(resp_buf, tid, STATUS_OK)
            }
            PROP_MAC_SRC_MATCH_EXTENDED_ADDRESSES => {
                arbiter.thread.src_match.clear_ext();
                while dec.remaining() >= 8 {
                    if let Ok(be) = dec.read_eui64() {
                        arbiter.thread.src_match.add_ext(reverse_eui64(be));
                    }
                }
                self.encode_last_status(resp_buf, tid, STATUS_OK)
            }
            PROP_MAC_SCAN_MASK => {
                if let Ok(ch) = dec.read_u8() {
                    if (MIN_CHANNEL..=MAX_CHANNEL).contains(&ch) {
                        self.scan_channel = ch;
                    }
                }
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u8(self.scan_channel);
                enc.len()
            }
            PROP_MAC_SCAN_PERIOD => {
                let Ok(p) = dec.read_u16() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                self.scan_period_ms = p;
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u16(p);
                enc.len()
            }
            PROP_MAC_SCAN_STATE => {
                let Ok(st) = dec.read_u8() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                self.scan_state = st;
                if st == SCAN_STATE_ENERGY {
                    self.pending_energy_scan = Some(PendingEnergyScan {
                        channel: self.scan_channel,
                        duration_ms: self.scan_period_ms,
                    });
                }
                let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_IS, prop);
                let _ = enc.write_u8(st);
                enc.len()
            }
            PROP_RCP_ENH_ACK_PROBING => {
                // Spinel format: S (short_addr) + E (ext_addr BE) + C (metrics_flags)
                let (Ok(short_addr), Ok(ext_be), Ok(flags)) =
                    (dec.read_u16(), dec.read_eui64(), dec.read_u8())
                else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                let ok = arbiter
                    .thread
                    .link_metrics
                    .configure(short_addr, reverse_eui64(ext_be), flags);
                self.encode_last_status(
                    resp_buf,
                    tid,
                    if ok { STATUS_OK } else { STATUS_NOMEM },
                )
            }
            PROP_RCP_MAC_KEY => {
                let status = match Self::decode_mac_keys(dec) {
                    Ok(keys) => { arbiter.thread.mac_keys = keys; STATUS_OK }
                    Err(status) => status,
                };
                self.encode_last_status(resp_buf, tid, status)
            }
            PROP_RCP_MAC_FRAME_COUNTER => {
                let Ok(fc) = dec.read_u32() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                let set_if_larger = dec.read_bool().unwrap_or(false);
                if !set_if_larger || fc > arbiter.thread.mac_frame_counter {
                    arbiter.thread.mac_frame_counter = fc;
                }
                self.encode_last_status(resp_buf, tid, STATUS_OK)
            }
            _ => self.encode_last_status(resp_buf, tid, STATUS_PROP_NOT_FOUND),
        }
    }

    fn decode_mac_keys(dec: &mut SpinelDecoder<'_>) -> Result<MacKeySet, u32> {
        let raw_mode = dec.read_u8().map_err(|_| STATUS_PARSE_ERROR)?;
        let key_id = dec.read_u8().map_err(|_| STATUS_PARSE_ERROR)?;
        let prev = dec.read_data_with_len().map_err(|_| STATUS_PARSE_ERROR)?;
        let curr = dec.read_data_with_len().map_err(|_| STATUS_PARSE_ERROR)?;
        let next = dec.read_data_with_len().map_err(|_| STATUS_PARSE_ERROR)?;
        // OTBR can supply either shifted or unshifted IEEE key-ID mode.
        let mode = (if raw_mode >= 8 { raw_mode >> 3 } else { raw_mode }) & 3;
        let mut keys = MacKeySet::empty();
        keys.key_id_mode = mode;
        keys.current_key_id = key_id;
        keys.valid = mode == 1 && curr.len() == 16;
        for (src, dst) in [(prev, &mut keys.prev_key), (curr, &mut keys.curr_key), (next, &mut keys.next_key)] {
            match src.len() {
                16 => dst.copy_from_slice(src),
                0 => (),
                _ => return Err(STATUS_INVALID_ARGUMENT),
            }
        }
        keys.refresh_expanded();
        Ok(keys)
    }

    fn handle_prop_insert(
        &mut self,
        tid: u8,
        prop: u32,
        dec: &mut SpinelDecoder<'_>,
        arbiter: &mut DualRadioArbiter,
        resp_buf: &mut [u8; MAX_SPINEL_FRAME],
    ) -> usize {
        match prop {
            PROP_MAC_SRC_MATCH_SHORT_ADDRESSES => {
                let Ok(addr) = dec.read_u16() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                if arbiter.thread.src_match.add_short(addr) {
                    let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_INSERTED, prop);
                    let _ = enc.write_u16(addr);
                    enc.len()
                } else {
                    self.encode_last_status(resp_buf, tid, STATUS_NOMEM)
                }
            }
            PROP_MAC_SRC_MATCH_EXTENDED_ADDRESSES => {
                let Ok(be) = dec.read_eui64() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                if arbiter.thread.src_match.add_ext(reverse_eui64(be)) {
                    let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_INSERTED, prop);
                    let _ = enc.write_bytes(&be);
                    enc.len()
                } else {
                    self.encode_last_status(resp_buf, tid, STATUS_NOMEM)
                }
            }
            _ => self.encode_last_status(resp_buf, tid, STATUS_PROP_NOT_FOUND),
        }
    }

    fn handle_prop_remove(
        &mut self,
        tid: u8,
        prop: u32,
        dec: &mut SpinelDecoder<'_>,
        arbiter: &mut DualRadioArbiter,
        resp_buf: &mut [u8; MAX_SPINEL_FRAME],
    ) -> usize {
        match prop {
            PROP_MAC_SRC_MATCH_SHORT_ADDRESSES => {
                let Ok(addr) = dec.read_u16() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                if arbiter.thread.src_match.remove_short(addr) {
                    let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_REMOVED, prop);
                    let _ = enc.write_u16(addr);
                    enc.len()
                } else {
                    self.encode_last_status(resp_buf, tid, STATUS_ITEM_NOT_FOUND)
                }
            }
            PROP_MAC_SRC_MATCH_EXTENDED_ADDRESSES => {
                let Ok(be) = dec.read_eui64() else {
                    return self.encode_last_status(resp_buf, tid, STATUS_PARSE_ERROR);
                };
                if arbiter.thread.src_match.remove_ext(reverse_eui64(be)) {
                    let mut enc = Self::begin_prop_is(resp_buf, tid, CMD_PROP_VALUE_REMOVED, prop);
                    let _ = enc.write_bytes(&be);
                    enc.len()
                } else {
                    self.encode_last_status(resp_buf, tid, STATUS_ITEM_NOT_FOUND)
                }
            }
            _ => self.encode_last_status(resp_buf, tid, STATUS_PROP_NOT_FOUND),
        }
    }

    fn handle_stream_raw_tx(
        &mut self,
        tid: u8,
        dec: &mut SpinelDecoder<'_>,
        arbiter: &mut DualRadioArbiter,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        if !self.raw_stream_enabled || !arbiter.thread.enabled {
            return self.finish_status(tid, STATUS_INVALID_STATE, hdlc_out);
        }
        if self.active_tx_valid {
            return self.finish_status(tid, STATUS_BUSY, hdlc_out);
        }

        let Ok(psdu) = dec.read_data_with_len() else {
            return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out);
        };
        if psdu.len() < 3 || psdu.len() > MAX_PSDU_LEN {
            return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out);
        }
        let Ok(channel) = dec.read_u8() else {
            return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out);
        };

        let max_csma = dec.read_u8().unwrap_or(4);
        let max_retries = dec.read_u8().unwrap_or(3);
        let csma_enable = dec.read_bool().unwrap_or(true);
        let mut is_header_updated = dec.read_bool().unwrap_or(false);
        let _is_a_retx = dec.read_bool().unwrap_or(false);
        let is_security_processed = dec.read_bool().unwrap_or(false);

        let Ok(mut req) = TxRequest::new(ProtocolId::Thread, tid, psdu, channel) else {
            return self.finish_status(tid, STATUS_PARSE_ERROR, hdlc_out);
        };
        req.csma_enable = csma_enable;
        req.max_csma_backoffs = max_csma;
        req.max_frame_retries = max_retries;
        req.is_header_updated = is_header_updated;
        req.is_security_processed = is_security_processed;

        let mut security_enabled = false;
        let mut used_key_id = 0u8;
        let mut used_fc = 0u32;

        // OT_RADIO_CAPS_TRANSMIT_SEC: populate key_id + frame_counter and encrypt if needed!
        if let Ok(hdr) = MacHeader::parse(&req.psdu[..req.len as usize]) {
            if let Some(aux) = hdr.aux_sec {
                security_enabled = true;
                if !is_security_processed && aux.key_id_mode == 1 && arbiter.thread.mac_keys.valid {
                    let key_id = arbiter.thread.mac_keys.current_key_id;
                    let fc = arbiter.thread.mac_frame_counter;
                    arbiter.thread.mac_frame_counter = fc.wrapping_add(1);

                    // Patch frame counter and key index directly into aux security header
                    let aux_offset = hdr.header_len - aux.encoded_len;
                    if !aux.frame_counter_suppression && aux_offset + 6 <= req.len as usize {
                        req.psdu[aux_offset + 1..aux_offset + 5].copy_from_slice(&fc.to_le_bytes());
                        req.psdu[aux_offset + 5] = key_id;
                    }

                    let mic_len = aux.mic_len();
                    let body_len = (req.len as usize).saturating_sub(FCS_LEN);
                    if body_len >= hdr.header_len + mic_len {
                        let payload_len = body_len - hdr.header_len - mic_len;
                        let key = arbiter.thread.mac_keys.curr_key;
                        let ext_le = arbiter.thread.ext_addr_le;
                        if secure_ieee802154_frame(
                            &mut req.psdu[..body_len],
                            hdr.header_len,
                            payload_len,
                            &key,
                            &ext_le,
                            fc,
                            aux.sec_level,
                        )
                        .is_ok()
                        {
                            let fcs = ieee802154_fcs(&req.psdu[..body_len]);
                            req.psdu[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
                            is_header_updated = true;
                            req.is_header_updated = true;
                            req.is_security_processed = true;
                            used_key_id = key_id;
                            used_fc = fc;
                        }
                    }
                } else {
                    used_key_id = aux.key_index;
                    used_fc = aux.frame_counter;
                }
            }
        }

        if arbiter.enqueue_tx(req).is_err() {
            return self.finish_status(tid, STATUS_NOMEM, hdlc_out);
        }

        self.active_tx = ActiveTxMeta {
            tid,
            header_updated: is_header_updated,
            security_enabled,
            key_id: used_key_id,
            frame_counter: used_fc,
        };
        self.active_tx_valid = true;
        // Async TX completion will be reported by `on_tx_done`.
        None
    }

    fn pack_radio_frame(
        enc: &mut SpinelEncoder<'_>,
        psdu: Option<&[u8]>,
        rssi: i8,
        lqi: u8,
        channel: u8,
        timestamp_us: u64,
        flags: u16,
        ack_key_id: u8,
        ack_fc: u32,
        error_code: u32,
    ) {
        if let Some(data) = psdu {
            let _ = enc.write_data_with_len(data);
        } else {
            let _ = enc.write_u16(0);
        }
        let _ = enc.write_i8(rssi);
        let _ = enc.write_i8(-128);
        let _ = enc.write_u16(flags);
        let _ = enc.write_struct(|e| {
            e.write_u8(channel)?;
            e.write_u8(lqi)?;
            e.write_u64(timestamp_us)
        });
        let _ = enc.write_struct(|e| e.write_packed_uint(error_code));
        let _ = enc.write_struct(|e| {
            e.write_u8(ack_key_id)?;
            e.write_u32(ack_fc)
        });
    }

    /// Encode a received Thread 802.15.4 frame as unsolicited `PROP_STREAM_RAW` HDLC bytes.
    pub fn on_rx_frame(
        &mut self,
        frame: &RxFrame,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        if !self.raw_stream_enabled {
            return None;
        }
        self.last_rssi_dbm = frame.rssi;
        let mut enc =
            Self::begin_prop_is(&mut self.raw_scratch, 0, CMD_PROP_VALUE_IS, PROP_STREAM_RAW);
        let mut flags = 0u16;
        if frame.ack_frame_pending {
            flags |= MD_FLAG_ACKED_FP;
        }
        if frame.ack_sec_used {
            flags |= MD_FLAG_ACKED_SEC;
        }
        Self::pack_radio_frame(
            &mut enc,
            Some(frame.as_slice()),
            frame.rssi,
            frame.lqi,
            frame.channel,
            frame.timestamp_us,
            flags,
            frame.ack_key_id,
            frame.ack_frame_counter,
            0,
        );
        encode_hdlc(enc.finish(), hdlc_out)
    }

    /// Encode a TX confirmation matching the pending Spinel `TID`.
    pub fn on_tx_done(
        &mut self,
        confirm: &TxConfirm,
        hdlc_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> Option<usize> {
        if !self.active_tx_valid {
            return None;
        }
        self.active_tx_valid = false;
        let meta = self.active_tx;
        let status = match confirm.status {
            TxStatus::Ok => STATUS_OK,
            TxStatus::NoAck => STATUS_NO_ACK,
            TxStatus::ChannelAccessFailure => STATUS_CCA_FAILURE,
            TxStatus::InvalidState => STATUS_INVALID_STATE,
            TxStatus::Aborted => STATUS_FAILURE,
        };

        let mut enc = Self::begin_prop_is(
            &mut self.raw_scratch,
            meta.tid,
            CMD_PROP_VALUE_IS,
            PROP_LAST_STATUS,
        );
        let _ = enc.write_packed_uint(status);
        let _ = enc.write_bool(confirm.ack_frame_pending);
        let _ = enc.write_bool(meta.header_updated);

        if confirm.status == TxStatus::Ok {
            let ack_slice = if confirm.ack_len > 0 {
                Some(&confirm.ack_psdu[..confirm.ack_len as usize])
            } else {
                None
            };
            Self::pack_radio_frame(
                &mut enc,
                ack_slice,
                confirm.ack_rssi,
                confirm.ack_lqi,
                0,
                0,
                0,
                0,
                0,
                0,
            );
        }

        if meta.security_enabled && meta.header_updated {
            let _ = enc.write_u8(meta.key_id);
            let _ = enc.write_u32(meta.frame_counter);
        }

        encode_hdlc(enc.finish(), hdlc_out)
    }

    /// Report completion of an energy scan back to `otbr-agent`.
    pub fn on_energy_scan_done(
        &mut self,
        channel: u8,
        max_rssi: i8,
        hdlc_result_out: &mut [u8; MAX_HDLC_FRAME],
        hdlc_idle_out: &mut [u8; MAX_HDLC_FRAME],
    ) -> (usize, usize) {
        self.scan_state = SCAN_STATE_IDLE;
        self.pending_energy_scan = None;

        let mut raw1 = [0u8; 32];
        let mut enc1 =
            Self::begin_prop_is(&mut raw1, 0, CMD_PROP_VALUE_IS, PROP_MAC_ENERGY_SCAN_RESULT);
        let _ = enc1.write_u8(channel);
        let _ = enc1.write_i8(max_rssi);
        let n1 = encode_hdlc(enc1.finish(), hdlc_result_out).unwrap_or(0);

        let mut raw2 = [0u8; 32];
        let mut enc2 = Self::begin_prop_is(&mut raw2, 0, CMD_PROP_VALUE_IS, PROP_MAC_SCAN_STATE);
        let _ = enc2.write_u8(SCAN_STATE_IDLE);
        let n2 = encode_hdlc(enc2.finish(), hdlc_idle_out).unwrap_or(0);

        (n1, n2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ieee802154_mac::{
        unsecure_ieee802154_frame, AuxSecurityHeader, Fcf, FrameType, FrameVersion, MacAddr,
    };

    fn send_spinel(
        rcp: &mut SpinelRcp,
        arb: &mut DualRadioArbiter,
        spinel_payload: &[u8],
    ) -> Option<([u8; MAX_SPINEL_FRAME], usize)> {
        let mut hdlc_tx = [0u8; MAX_HDLC_FRAME];
        let n = encode_hdlc(spinel_payload, &mut hdlc_tx).unwrap();
        let mut hdlc_rx = [0u8; MAX_HDLC_FRAME];
        let mut reply_len = None;
        for &b in &hdlc_tx[..n] {
            if let Some(len) = rcp.feed_byte(b, arb, 123_456, &mut hdlc_rx) {
                reply_len = Some(len);
            }
        }
        let len = reply_len?;
        let mut dec = HdlcDecoder::new();
        for &b in &hdlc_rx[..len] {
            if let Some(payload) = dec.feed(b) {
                let mut out = [0u8; MAX_SPINEL_FRAME];
                out[..payload.len()].copy_from_slice(payload);
                return Some((out, payload.len()));
            }
        }
        None
    }

    #[test]
    fn prepared_get_matches_regular_dispatch() {
        let mut arb = DualRadioArbiter::new([0xab; 8]);
        arb.thread.pan_id = 0x1234;
        arb.thread.enabled = true;
        let mut rcp = SpinelRcp::new(arb.thread.ext_addr_le);
        for prop in [PROP_PROTOCOL_VERSION, PROP_NCP_VERSION, PROP_RCP_TIMESTAMP,
            PROP_PHY_ENABLED, PROP_PHY_CHAN, PROP_PHY_TX_POWER, PROP_MAC_15_4_LADDR,
            PROP_MAC_15_4_SADDR, PROP_MAC_15_4_PANID, PROP_MAC_PROMISCUOUS_MODE,
            PROP_MAC_SRC_MATCH_ENABLED, PROP_VENDOR_DIAG, 0x7777] {
            let mut input = [0; 8];
            let mut enc = SpinelEncoder::new(&mut input);
            enc.write_u8(0x87).unwrap();
            enc.write_packed_uint(CMD_PROP_VALUE_GET).unwrap();
            enc.write_packed_uint(prop).unwrap();
            let cmd = enc.finish();
            let (tid, prop) = SpinelRcp::get_request(cmd).unwrap();
            let snapshot = if SpinelRcp::get_needs_radio(prop) { RadioProperties::from(&arb) } else { RadioProperties::default() };
            let mut expected = [0; MAX_HDLC_FRAME];
            let mut got = [0; MAX_HDLC_FRAME];
            let n = rcp.handle_spinel_frame(cmd, &mut arb, 0x123456, &mut expected).unwrap();
            let m = rcp.reply_get(tid, prop, snapshot, 0x123456, &mut got).unwrap();
            assert_eq!(got[..m], expected[..n], "property {prop:#x}");
        }
        assert_eq!(SpinelRcp::get_request(&[0x87, CMD_PROP_VALUE_GET as u8]), None);
    }

    #[test]
    fn prepared_key_update_validates_lengths_before_commit() {
        let mut frame = [0; 40];
        let mut enc = SpinelEncoder::new(&mut frame);
        enc.write_u8(0x87).unwrap();
        enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
        enc.write_packed_uint(PROP_RCP_MAC_KEY).unwrap();
        enc.write_u8(8).unwrap();
        enc.write_u8(5).unwrap();
        enc.write_u16(0).unwrap();
        enc.write_u16(16).unwrap();
        enc.write_bytes(&[0x55; 16]).unwrap();
        enc.write_u16(0).unwrap();
        let data = enc.finish();
        let (tid, keys) = SpinelRcp::prepare_mac_key_update(data).unwrap();
        assert_eq!(tid, 7);
        let keys = keys.unwrap();
        assert!(keys.valid);
        assert_eq!(keys.current_key_id, 5);
        assert_eq!(keys.curr_key, [0x55; 16]);
        assert_eq!(SpinelRcp::prepare_mac_key_update(&data[..data.len() - 1]).unwrap().1.err(), Some(STATUS_PARSE_ERROR));
    }

    #[test]
    fn otbr_startup_handshake_and_secured_tx_rx() {
        let eui_le = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut arb = DualRadioArbiter::new(eui_le);
        let mut rcp = SpinelRcp::new(arb.thread.ext_addr_le);

        // 1) GET PROTOCOL_VERSION
        let mut cmd = [0u8; 64];
        let mut enc = SpinelEncoder::new(&mut cmd);
        enc.write_u8(0x81).unwrap();
        enc.write_packed_uint(CMD_PROP_VALUE_GET).unwrap();
        enc.write_packed_uint(PROP_PROTOCOL_VERSION).unwrap();
        let (resp, rlen) = send_spinel(&mut rcp, &mut arb, enc.finish()).unwrap();
        let mut dec = SpinelDecoder::new(&resp[..rlen]);
        assert_eq!(dec.read_u8().unwrap(), 0x81);
        assert_eq!(dec.read_packed_uint().unwrap(), CMD_PROP_VALUE_IS);
        assert_eq!(dec.read_packed_uint().unwrap(), PROP_PROTOCOL_VERSION);
        assert_eq!(dec.read_packed_uint().unwrap(), 4);
        assert_eq!(dec.read_packed_uint().unwrap(), 3);

        // 2) SET PHY_ENABLED=true, PHY_CHAN=15, PANID=0xABCD, SADDR=0x1000, RAW_STREAM=true
        for (tid, prop, bytes) in [
            (2u8, PROP_PHY_ENABLED, &[1u8][..]),
            (3, PROP_PHY_CHAN, &[15u8][..]),
            (4, PROP_MAC_15_4_PANID, &0xABCDu16.to_le_bytes()[..]),
            (5, PROP_MAC_15_4_SADDR, &0x1000u16.to_le_bytes()[..]),
            (6, PROP_MAC_RAW_STREAM_ENABLED, &[1u8][..]),
        ] {
            let mut enc = SpinelEncoder::new(&mut cmd);
            enc.write_u8(0x80 | tid).unwrap();
            enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
            enc.write_packed_uint(prop).unwrap();
            enc.write_bytes(bytes).unwrap();
            let (resp, _) = send_spinel(&mut rcp, &mut arb, enc.finish()).unwrap();
            assert_eq!(resp[0], 0x80 | tid);
        }
        assert!(arb.thread.enabled);
        assert_eq!(arb.active_channel, 15);
        assert_eq!(arb.thread.pan_id, 0xABCD);
        assert_eq!(arb.thread.short_addr, 0x1000);

        // 3) SET RCP_MAC_KEY & RCP_MAC_FRAME_COUNTER
        let key = [0x5Au8; 16];
        let mut enc = SpinelEncoder::new(&mut cmd);
        enc.write_u8(0x87).unwrap();
        enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
        enc.write_packed_uint(PROP_RCP_MAC_KEY).unwrap();
        enc.write_u8(1).unwrap(); // key_id_mode = 1
        enc.write_u8(5).unwrap(); // key_id = 5
        enc.write_data_with_len(&[0x11; 16]).unwrap();
        enc.write_data_with_len(&key).unwrap();
        enc.write_data_with_len(&[0x99; 16]).unwrap();
        let (resp, rlen) = send_spinel(&mut rcp, &mut arb, enc.finish()).unwrap();
        let mut dec = SpinelDecoder::new(&resp[..rlen]);
        assert_eq!(dec.read_u8().unwrap(), 0x87);
        assert_eq!(dec.read_packed_uint().unwrap(), CMD_PROP_VALUE_IS);
        assert_eq!(dec.read_packed_uint().unwrap(), PROP_LAST_STATUS);
        assert_eq!(dec.read_packed_uint().unwrap(), STATUS_OK);

        let mut enc = SpinelEncoder::new(&mut cmd);
        enc.write_u8(0x88).unwrap();
        enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
        enc.write_packed_uint(PROP_RCP_MAC_FRAME_COUNTER).unwrap();
        enc.write_u32(1000).unwrap();
        let _ = send_spinel(&mut rcp, &mut arb, enc.finish()).unwrap();
        assert_eq!(arb.thread.mac_frame_counter, 1000);

        // 4) SET STREAM_RAW with unencrypted 2015 frame -> RCP auto-assigns FC=1000, key_id=5, encrypts!
        let hdr = MacHeader {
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
            seq: Some(0x33),
            dest_pan: Some(0xABCD),
            dest_addr: MacAddr::Short(0x1002),
            src_pan: Some(0xABCD),
            src_addr: MacAddr::Short(0x1000),
            aux_sec: Some(AuxSecurityHeader {
                sec_level: 5,
                key_id_mode: 1,
                frame_counter_suppression: false,
                frame_counter: 0,
                key_source: [0; 8],
                key_source_len: 0,
                key_index: 0,
                encoded_len: 6,
            }),
            header_len: 0,
        };
        let mut psdu = [0u8; 64];
        let hlen = hdr.write(&mut psdu).unwrap();
        let plain = b"MatterOverThread";
        psdu[hlen..hlen + plain.len()].copy_from_slice(plain);
        let total_psdu_len = hlen + plain.len() + 4 + FCS_LEN; // 4B MIC + 2B FCS

        let mut tx_cmd = [0u8; 160];
        let mut enc = SpinelEncoder::new(&mut tx_cmd);
        enc.write_u8(0x89).unwrap(); // TID = 9
        enc.write_packed_uint(CMD_PROP_VALUE_SET).unwrap();
        enc.write_packed_uint(PROP_STREAM_RAW).unwrap();
        enc.write_data_with_len(&psdu[..total_psdu_len]).unwrap();
        enc.write_u8(15).unwrap(); // channel
        enc.write_u8(4).unwrap(); // csma backoffs
        enc.write_u8(3).unwrap(); // retries
        enc.write_bool(true).unwrap(); // csma
        enc.write_bool(false).unwrap(); // is_header_updated
        enc.write_bool(false).unwrap(); // is_a_retx
        enc.write_bool(false).unwrap(); // is_security_processed

        // Async TX returns None immediately, queues frame in arbiter!
        assert!(send_spinel(&mut rcp, &mut arb, enc.finish()).is_none());
        let mut tx_req = arb.dequeue_next_tx().unwrap();
        assert_eq!(tx_req.owner, ProtocolId::Thread);
        assert_eq!(tx_req.token, 9);

        // Verify the queued frame was genuinely encrypted with FC=1000, key_id=5!
        let parsed = MacHeader::parse(tx_req.as_slice()).unwrap();
        assert_eq!(parsed.aux_sec.unwrap().frame_counter, 1000);
        assert_eq!(parsed.aux_sec.unwrap().key_index, 5);
        assert_ne!(&tx_req.psdu[hlen..hlen + plain.len()], plain);

        let dec_len = unsecure_ieee802154_frame(
            &mut tx_req.psdu,
            parsed.header_len,
            tx_req.len as usize - FCS_LEN,
            &key,
            &arb.thread.ext_addr_le,
            1000,
            5,
        )
        .unwrap();
        assert_eq!(&tx_req.psdu[parsed.header_len..parsed.header_len + dec_len], plain);

        // 5) Complete TX -> Spinel emits LAST_STATUS=OK with TID=9, key_id=5, fc=1000!
        let mut hdlc_done = [0u8; MAX_HDLC_FRAME];
        let done_len = rcp
            .on_tx_done(&TxConfirm::simple(ProtocolId::Thread, 9, TxStatus::Ok), &mut hdlc_done)
            .unwrap();
        let mut hdec = HdlcDecoder::new();
        let mut done_payload = [0u8; MAX_SPINEL_FRAME];
        let mut done_payload_len = 0;
        for &b in &hdlc_done[..done_len] {
            if let Some(p) = hdec.feed(b) {
                done_payload[..p.len()].copy_from_slice(p);
                done_payload_len = p.len();
            }
        }
        let mut sdec = SpinelDecoder::new(&done_payload[..done_payload_len]);
        assert_eq!(sdec.read_u8().unwrap(), 0x89);
        assert_eq!(sdec.read_packed_uint().unwrap(), CMD_PROP_VALUE_IS);
        assert_eq!(sdec.read_packed_uint().unwrap(), PROP_LAST_STATUS);
        assert_eq!(sdec.read_packed_uint().unwrap(), STATUS_OK);
        assert_eq!(sdec.read_bool().unwrap(), false); // frame_pending
        assert_eq!(sdec.read_bool().unwrap(), true); // header_updated
    }
}
