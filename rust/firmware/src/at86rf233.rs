//! AT86RF233 streaming RX_ON + 192 us Fast-ACK + CSMA-CA TX + Energy Scan driver
//! tailored for Dresden Elektronik ConBee II (`SERCOM4` + `RFCTRL` + `EIC` + `TC4`/`TC5`).

use dual_radio::{
    DualRadioArbiter, ProtocolId, RxDecision, RxFrame, TxConfirm, TxRequest, TxStatus,
};
use ieee802154_mac::{FrameType, MacHeader, MAX_PSDU_LEN};

use crate::samr21::spi_rf::{
    init_conbee2_fe_ctrl, init_radio_timers, init_trx_eic, init_trx_spi_and_pins, spi_cs_high,
    spi_cs_low, spi_read_buf, spi_write_buf, spi_xfer, tc4_start_oneshot_us, tc4_stop,
    tc5_now_us64, trx_set_rstn, trx_set_slp_tr,
};

#[cfg(feature = "early-rx")]
use crate::rx_overlap::{ack_strobe_delay, fcs_octet, Overlap};
#[cfg(feature = "early-rx")]
use crate::samr21::spi_rf::{
    spi_read_buf_observe, spi_read_live_octet, tc5_arm_rx_compare, tc5_cancel_rx_compare,
    trx_irq_pin_high,
};

// AT86RF233 SPI commands
const CMD_REG_READ: u8 = 0x80;
const CMD_REG_WRITE: u8 = 0xC0;
const CMD_FB_READ: u8 = 0x20;
const CMD_FB_WRITE: u8 = 0x60;
#[cfg(feature = "early-rx")]
const CMD_SRAM_READ: u8 = 0x00;

// AT86RF233 Register addresses (verified against samr21At86rf233.h)
const REG_TRX_STATUS: u8 = 0x01;
const REG_TRX_STATE: u8 = 0x02;
const REG_TRX_CTRL_1: u8 = 0x04;
const REG_PHY_TX_PWR: u8 = 0x05;
const REG_PHY_RSSI: u8 = 0x06;
const REG_PHY_ED_LEVEL: u8 = 0x07;
const REG_PHY_CC_CCA: u8 = 0x08;
const REG_CCA_THRES: u8 = 0x09;
const REG_TRX_CTRL_2: u8 = 0x0C;
const REG_IRQ_MASK: u8 = 0x0E;
const REG_IRQ_STATUS: u8 = 0x0F;
const REG_PART_NUM: u8 = 0x1C;

// AT86RF233 TRX states / commands
const STATE_BUSY_RX: u8 = 0x01;
const STATE_TRX_OFF: u8 = 0x08;
#[allow(dead_code)]
const STATE_PLL_ON: u8 = 0x09;

#[allow(dead_code)]
const TRX_CMD_TX_START: u8 = 0x02;
const TRX_CMD_FORCE_TRX_OFF: u8 = 0x03;
const TRX_CMD_FORCE_PLL_ON: u8 = 0x04;
const TRX_CMD_RX_ON: u8 = 0x06;

// IRQ bits
#[allow(dead_code)]
const IRQ_RX_START: u8 = 1 << 2;
const IRQ_TRX_END: u8 = 1 << 3;
const IRQ_CCA_ED_DONE: u8 = 1 << 4;

const RSSI_BASE_DBM: i8 = -94;
const ACK_TIMEOUT_US: u16 = 900;

/// ConBee II calibrated TX power table (from samr21Trx.c:653, dBm * 10 for integer comparison).
const CONBEE2_TX_PWR_TENTH_DBM: [i16; 16] = [
    119, 117, 116, 115, 113, 112, 110, 107, 104, 101, 93, 82, 64, 39, 1, -58,
];

#[derive(Clone, Copy)]
struct PendingTxState {
    req: TxRequest,
    nb: u8,
    be: u8,
    retries_left: u8,
    expected_seq: Option<u8>,
    target_us: u32,
}

impl PendingTxState {
    const fn zeroed() -> Self {
        Self {
            req: TxRequest {
                owner: ProtocolId::Zigbee,
                token: 0,
                psdu: [0u8; MAX_PSDU_LEN],
                len: 0,
                channel: 0,
                csma_enable: false,
                max_csma_backoffs: 0,
                max_frame_retries: 0,
                ack_requested: false,
                is_header_updated: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            },
            nb: 0,
            be: 0,
            retries_left: 0,
            expected_seq: None,
            target_us: 0,
        }
    }
}

/// Compact 4-byte radio state machine enum (all large TX/RX buffers live in-place in `At86rf233Driver`
/// so state transitions never copy 148-byte structs on the stack inside Priority-0 ISRs!).
#[derive(Clone, Copy)]
enum RadioMode {
    RxListening,
    #[cfg(feature = "early-rx")]
    AckScheduled {
        deliver_zigbee: bool,
        deliver_thread: bool,
    },
    SendingAck {
        deliver_zigbee: bool,
        deliver_thread: bool,
        resume_tx: bool,
    },
    TxScheduled,
    TxBackoff,
    TxCcaWait,
    TxSending,
    TxWaitAck,
    EnergyScan {
        channel: u8,
        restore_channel: u8,
    },
}

/// Compact 4-byte signal emitted by `At86rf233Driver` ISRs (payload lives in-place in `rx_buf`/`tx_confirm`).
#[derive(Clone, Copy)]
pub enum RadioEvent {
    None,
    RxDelivered { zigbee: bool, thread: bool },
    TxDone,
    EnergyScanDone { channel: u8, max_rssi: i8 },
}

pub struct At86rf233Driver {
    mode: RadioMode,
    pub rx_buf: RxFrame,
    pub tx_confirm: TxConfirm,
    rx_dec: core::mem::MaybeUninit<RxDecision>,
    tx: PendingTxState,
    rng_state: u32,
    current_channel: u8,
    current_tx_pwr_reg: u8,
    current_cca_thres_reg: u8,
    pub part_num: u8,
    #[cfg(feature = "early-rx")]
    overlap: Option<Overlap>,
    #[cfg(feature = "early-rx")]
    overlap_failure_streak: u8,
    #[cfg(feature = "early-rx")]
    pub overlap_diag: [u32; 16],
}

impl At86rf233Driver {
    /// All-zero `.bss` constructor (0 B in `.data`/Flash); `init_hardware()` sets runtime defaults.
    pub const fn new_zeroed() -> Self {
        Self {
            mode: RadioMode::RxListening,
            rx_buf: RxFrame::zeroed(),
            tx_confirm: TxConfirm::zeroed(),
            rx_dec: core::mem::MaybeUninit::zeroed(),
            tx: PendingTxState::zeroed(),
            rng_state: 0,
            current_channel: 0,
            current_tx_pwr_reg: 0,
            current_cca_thres_reg: 0,
            part_num: 0,
            #[cfg(feature = "early-rx")]
            overlap: None,
            #[cfg(feature = "early-rx")]
            overlap_failure_streak: 0,
            #[cfg(feature = "early-rx")]
            overlap_diag: [0; 16],
        }
    }

    pub fn init_hardware(&mut self, initial_channel: u8) {
        self.rx_dec.write(RxDecision::drop_frame());
        self.current_tx_pwr_reg = 0x07;
        self.current_cca_thres_reg = 0x09;
        init_conbee2_fe_ctrl();
        init_trx_spi_and_pins();
        init_radio_timers();

        // AT86RF233 was already hardware-reset while on OSC8M inside `init_clocks()` so its
        // 1 MHz CLKM stays continuous for the crystal-locked 48 MHz DFLL48M. Keep RSTN=HIGH, SLP_TR=LOW.
        trx_set_slp_tr(false);
        trx_set_rstn(false);

        self.mode = RadioMode::RxListening;
        self.current_channel = initial_channel;
        self.current_tx_pwr_reg = 0x07;
        self.current_cca_thres_reg = 0x09;

        self.part_num = self.read_reg(REG_PART_NUM);
        self.write_reg(REG_TRX_STATE, TRX_CMD_FORCE_TRX_OFF);
        self.wait_state(STATE_TRX_OFF);

        // Configure ConBee II AT86RF233 registers (exact match to samr21Trx.c;
        // do NOT rewrite TRX_CTRL_0 after DFLL48M is locked to CLKM to avoid clock glitches).
        self.write_reg(REG_TRX_CTRL_1, 0xB4); // PA_EXT_EN=1 | TX_AUTO_CRC_ON=1 | RX_BL_CTRL=1 | SPI_CMD_MODE=1
        self.write_reg(REG_TRX_CTRL_2, 0x80); // RX_SAFE_MODE=1
        self.write_reg(REG_PHY_TX_PWR, 0x07); // +10.7 dBm ConBee II calibrated default
        self.write_reg(REG_CCA_THRES, 0xC0 | self.current_cca_thres_reg); // -76 dBm default
        // IEEE 802.15.4-2006 §6.9.9 Mode 3 (AT86RF233 CCA_MODE = 0b11 = 0x60: CS AND ED):
        // Reports busy only when an actual 802.15.4 O-QPSK carrier AND energy > threshold
        // are both present, preventing broadband USB 3.0 / server EMI from deadlocking TX.
        let init_ch = initial_channel.clamp(11, 26);
        self.current_channel = init_ch;
        self.write_reg(REG_PHY_CC_CCA, 0x60 | (init_ch & 0x1F));

        let _ = self.read_reg(REG_IRQ_STATUS);
        let mask = IRQ_TRX_END | IRQ_CCA_ED_DONE;
        #[cfg(feature = "early-rx")]
        let mask = mask | IRQ_RX_START;
        self.write_reg(REG_IRQ_MASK, mask);
        init_trx_eic();

        self.enter_rx_on();

        // Seed fast 1-cycle xorshift32 PRNG from hardware RF thermal noise + TC5 timer once at boot
        let mut seed = (tc5_now_us64() as u32) ^ 0x9E37_79B9;
        for _ in 0..8 {
            seed = (seed << 2) ^ ((self.read_reg(REG_PHY_RSSI) >> 5) as u32 & 0x03);
        }
        self.rng_state = if seed == 0 { 0xA5A5_1337 } else { seed };
    }

    #[inline]
    pub fn is_idle_rx(&self) -> bool {
        matches!(self.mode, RadioMode::RxListening)
    }

    pub fn read_reg(&self, addr: u8) -> u8 {
        spi_cs_low();
        let _ = spi_xfer(CMD_REG_READ | (addr & 0x3F));
        let val = spi_xfer(0x00);
        spi_cs_high();
        val
    }

    pub fn write_reg(&self, addr: u8, val: u8) {
        spi_cs_low();
        let _ = spi_xfer(CMD_REG_WRITE | (addr & 0x3F));
        let _ = spi_xfer(val);
        spi_cs_high();
    }

    fn wait_state(&self, target: u8) {
        for _ in 0..5000 {
            if (self.read_reg(REG_TRX_STATUS) & 0x1F) == target {
                return;
            }
        }
    }

    pub fn set_channel(&mut self, channel: u8) {
        let ch = channel.clamp(11, 26);
        if self.current_channel == ch {
            return;
        }
        #[cfg(feature = "early-rx")]
        self.cancel_overlap();
        self.current_channel = ch;
        self.write_reg(REG_PHY_CC_CCA, 0x60 | (ch & 0x1F));
    }

    /// Sample live ambient RSSI (in dBm) directly from AT86RF233 `REG_PHY_RSSI` when idle in RX.
    /// Per AT86RF233 datasheet §8.3.4: 0 -> -94 dBm, 1..=28 -> -91 + 3*(val - 1) dBm.
    pub fn sample_live_rssi_dbm(&self) -> Option<i8> {
        if !self.is_idle_rx() {
            return None;
        }
        let raw = self.read_reg(REG_PHY_RSSI) & 0x1F;
        let dbm = if raw == 0 {
            RSSI_BASE_DBM
        } else {
            ((-91i16) + 3 * ((raw as i16) - 1)).clamp(-94, -10) as i8
        };
        Some(dbm)
    }

    pub fn set_tx_power_dbm(&mut self, dbm: i8) {
        let target = (dbm as i16) * 10;
        let mut best_idx = 0x07u8;
        let mut best_err = i16::MAX;
        for (i, &val) in CONBEE2_TX_PWR_TENTH_DBM.iter().enumerate() {
            let err = (val - target).abs();
            if err < best_err {
                best_err = err;
                best_idx = i as u8;
            }
        }
        if best_idx != self.current_tx_pwr_reg {
            self.current_tx_pwr_reg = best_idx;
            self.write_reg(REG_PHY_TX_PWR, best_idx);
        }
    }

    pub fn set_cca_threshold_dbm(&mut self, dbm: i8) {
        // AT86RF233 CCA_ED_THRES: threshold = RSSI_BASE_DBM (-94) + 2 * reg (0..15)
        let delta = (dbm as i16 - RSSI_BASE_DBM as i16).clamp(0, 30);
        let reg = (delta / 2) as u8;
        if reg != self.current_cca_thres_reg {
            self.current_cca_thres_reg = reg;
            self.write_reg(REG_CCA_THRES, 0xC0 | reg);
        }
    }

    fn enter_rx_on(&mut self) {
        self.write_reg(REG_TRX_STATE, TRX_CMD_RX_ON);
        self.mode = RadioMode::RxListening;
    }

    #[inline(always)]
    fn random_u8(&mut self) -> u8 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng_state = x;
        x as u8
    }

    fn upload_frame_and_tx(&self, psdu: &[u8], total_psdu_len: usize) {
        self.load_tx_frame(psdu, total_psdu_len);
        Self::pulse_tx();
    }

    fn load_tx_frame(&self, psdu: &[u8], total_psdu_len: usize) {
        // AT86RF233 TX_AUTO_CRC_ON=1 computes & appends the trailing 2-byte FCS automatically
        // when we write PHR = total_psdu_len and upload total_psdu_len - 2 body bytes.
        // Wait 1.33 us (64 cycles @ 48 MHz > t_TR4 = 1.0 us) for RX_ON -> PLL_ON cleanly without SPI polling.
        let body_len = total_psdu_len.saturating_sub(2);
        self.write_reg(REG_TRX_STATE, TRX_CMD_FORCE_PLL_ON);
        for _ in 0..64 {
            cortex_m::asm::nop();
        }

        spi_cs_low();
        let _ = spi_xfer(CMD_FB_WRITE);
        let _ = spi_xfer(total_psdu_len as u8);
        spi_write_buf(&psdu[..body_len]);
        spi_cs_high();
    }

    fn pulse_tx() {
        // Trigger immediate transmission via hardware SLP_TR rising edge (>= 65 ns pulse in PLL_ON,
        // ~0.15 us vs ~4 us SPI TX_START register write).
        trx_set_slp_tr(true);
        for _ in 0..8 {
            cortex_m::asm::nop();
        }
        trx_set_slp_tr(false);
    }

    /// Download received frame directly into `self.rx_buf` without pre-zeroing or returning by value.
    /// Computes exact IEEE 802.15.4 SFD arrival timestamp from `irq_us - (phr + 1) * 32 us`
    /// (250 kbps O-QPSK = 32 us/byte, removing SPI download latency & frame-length drift).
    fn download_rx_into_buf(&mut self, irq_us: u64) -> bool {
        spi_cs_low();
        let _ = spi_xfer(CMD_FB_READ);
        let phr = spi_xfer(0x00) as usize;
        if !(3..=MAX_PSDU_LEN).contains(&phr) {
            spi_cs_high();
            return false;
        }
        spi_read_buf(&mut self.rx_buf.psdu[..phr]);
        let mut trailer = [0u8; 3];
        spi_read_buf(&mut trailer);
        spi_cs_high();

        let lqi = trailer[0];
        let ed = trailer[1];
        let rx_status = trailer[2];

        // Bit 7 of RX_STATUS = RX_CRC_VALID
        if (rx_status & 0x80) == 0 {
            return false;
        }

        self.set_rx_metadata(
            phr as u8,
            lqi,
            ed,
            irq_us.saturating_sub(((phr as u64) + 1) * 32),
        );
        true
    }

    fn set_rx_metadata(&mut self, len: u8, lqi: u8, ed: u8, sfd_us: u64) {
        self.rx_buf.len = len;
        self.rx_buf.lqi = lqi;
        self.rx_buf.rssi = RSSI_BASE_DBM.saturating_add(ed.min(84) as i8);
        self.rx_buf.channel = self.current_channel;
        self.rx_buf.timestamp_us = sfd_us;
        self.rx_buf.ack_sent = false;
        self.rx_buf.ack_frame_pending = false;
        self.rx_buf.ack_sec_used = false;
        self.rx_buf.ack_key_id = 0;
        self.rx_buf.ack_frame_counter = 0;
    }

    /// Process a completed RX frame (from `RxListening`, `TxBackoff`, or `TxCcaWait`) and send
    /// its Imm-ACK or Enh-ACK immediately before resuming any deferred TX backoff.
    fn handle_rx_complete(
        &mut self,
        arbiter: &mut DualRadioArbiter,
        resume_tx: bool,
        irq_us: u64,
    ) -> RadioEvent {
        if !self.download_rx_into_buf(irq_us) {
            if resume_tx {
                self.mode = RadioMode::TxBackoff;
                tc4_start_oneshot_us(320);
            }
            return RadioEvent::None;
        }
        self.finish_loaded_rx(arbiter, resume_tx, None)
    }

    fn finish_loaded_rx(
        &mut self,
        arbiter: &mut DualRadioArbiter,
        resume_tx: bool,
        _early_phy_end: Option<u64>,
    ) -> RadioEvent {
        let rx_dec = unsafe { self.rx_dec.assume_init_mut() };
        arbiter.process_rx_header_into_at_rf(
            self.rx_buf.as_slice(),
            self.rx_buf.timestamp_us as u32,
            self.rx_buf.lqi,
            self.rx_buf.rssi,
            rx_dec,
        );
        if !rx_dec.deliver_zigbee && !rx_dec.deliver_thread {
            if resume_tx {
                self.mode = RadioMode::TxBackoff;
                tc4_start_oneshot_us(192);
            }
            return RadioEvent::None;
        }

        self.rx_buf.ack_sent = rx_dec.ack_len > 0;
        self.rx_buf.ack_frame_pending = rx_dec.ack_frame_pending;
        self.rx_buf.ack_sec_used = rx_dec.ack_sec_used;
        self.rx_buf.ack_key_id = rx_dec.ack_key_id;
        self.rx_buf.ack_frame_counter = rx_dec.ack_frame_counter;

        let ack_len = rx_dec.ack_len;
        let deliver_zigbee = rx_dec.deliver_zigbee;
        let deliver_thread = rx_dec.deliver_thread;
        if ack_len >= 5 {
            // Transmit Imm-ACK or secured Enh-ACK immediately inside 192 us AIFS turnaround!
            let ack_psdu = unsafe { &self.rx_dec.assume_init_ref().ack_psdu };
            #[cfg(feature = "early-rx")]
            if let Some(end_us) = _early_phy_end {
                // Only plain RX_LISTENING uses overlap; TC4 is otherwise free.
                // Load the ACK now, but don't strobe it before the target.
                self.load_tx_frame(ack_psdu, ack_len);
                if let Some(delay) = ack_strobe_delay(end_us, tc5_now_us64()) {
                    self.mode = RadioMode::AckScheduled {
                        deliver_zigbee,
                        deliver_thread,
                    };
                    tc4_start_oneshot_us(delay);
                    return RadioEvent::None;
                }
                Self::pulse_tx();
                self.mode = RadioMode::SendingAck {
                    deliver_zigbee,
                    deliver_thread,
                    resume_tx: false,
                };
                return RadioEvent::None;
            }
            self.upload_frame_and_tx(ack_psdu, ack_len);
            self.mode = RadioMode::SendingAck {
                deliver_zigbee,
                deliver_thread,
                resume_tx,
            };
            RadioEvent::None
        } else {
            if resume_tx {
                self.mode = RadioMode::TxBackoff;
                tc4_start_oneshot_us(192);
            }
            RadioEvent::RxDelivered {
                zigbee: deliver_zigbee,
                thread: deliver_thread,
            }
        }
    }

    fn trigger_cca_now(&mut self) {
        if (self.read_reg(REG_TRX_STATUS) & 0x1F) == STATE_BUSY_RX {
            self.mode = RadioMode::TxBackoff;
            tc4_start_oneshot_us(640);
            return;
        }
        let cca_reg = self.read_reg(REG_PHY_CC_CCA);
        self.write_reg(REG_PHY_CC_CCA, cca_reg | 0x80);
        self.mode = RadioMode::TxCcaWait;
        tc4_start_oneshot_us(400);
    }

    fn handle_cca_result(&mut self, clear: bool) -> RadioEvent {
        if clear {
            self.begin_tx_now();
            RadioEvent::None
        } else if self.tx.nb < self.tx.req.max_csma_backoffs {
            let next_be = (self.tx.be + 1).min(5);
            let mask = (1u8 << next_be) - 1;
            let slots = (self.random_u8() & mask) as u16;
            self.tx.nb += 1;
            self.tx.be = next_be;
            if slots == 0 {
                self.trigger_cca_now();
            } else {
                self.mode = RadioMode::TxBackoff;
                tc4_start_oneshot_us(slots * 320);
            }
            RadioEvent::None
        } else {
            self.enter_rx_on();
            self.tx_confirm = TxConfirm::simple(
                self.tx.req.owner,
                self.tx.req.token,
                TxStatus::ChannelAccessFailure,
            );
            RadioEvent::TxDone
        }
    }

    /// Start an outgoing 802.15.4 transmission (from either Zigbee or Thread),
    /// supporting Thread 1.4 hardware-timed TX (`tx_delay_us > 0`) via TC4 + TC5.
    pub fn start_tx(&mut self, req: TxRequest) -> bool {
        if !self.is_idle_rx() {
            return false;
        }
        #[cfg(feature = "early-rx")]
        self.cancel_overlap();
        self.set_channel(req.channel);
        self.tx.expected_seq = MacHeader::parse(req.as_slice()).ok().and_then(|h| h.seq);
        self.tx.retries_left = req.max_frame_retries;
        self.tx.nb = 0;
        self.tx.be = 3; // macMinBE = 3
        let csma = req.csma_enable;
        let tx_delay = req.tx_delay_us;
        let tx_base = req.tx_delay_base_time_us;
        self.tx.req = req;

        if tx_delay > 0 {
            let target = tx_base.wrapping_add(tx_delay);
            let now = tc5_now_us64() as u32;
            let rem = target.wrapping_sub(now);
            if (180..2_000_000).contains(&rem) {
                self.tx.target_us = target;
                self.mode = RadioMode::TxScheduled;
                tc4_start_oneshot_us((rem - 120).min(60_000) as u16);
                return true;
            }
        }
        self.tx.target_us = 0;

        if csma {
            let slots = (self.random_u8() & 0x07) as u16;
            if slots == 0 {
                // Zero-slot backoff: trigger hardware CCA immediately without TC4 wait!
                self.trigger_cca_now();
            } else {
                self.mode = RadioMode::TxBackoff;
                tc4_start_oneshot_us(slots * 320);
            }
        } else {
            self.begin_tx_now();
        }
        true
    }

    fn begin_tx_now(&mut self) {
        self.mode = RadioMode::TxSending;
        self.upload_frame_and_tx(&self.tx.req.psdu, self.tx.req.len as usize);
    }

    /// Start a hardware ED energy scan on `channel`.
    pub fn start_energy_scan(&mut self, channel: u8) -> bool {
        if !self.is_idle_rx() {
            return false;
        }
        #[cfg(feature = "early-rx")]
        self.cancel_overlap();
        let restore = self.current_channel;
        self.set_channel(channel);
        self.mode = RadioMode::EnergyScan {
            channel,
            restore_channel: restore,
        };
        // Writing any value to PHY_ED_LEVEL in RX_ON initiates a 128 us ED measurement
        self.write_reg(REG_PHY_ED_LEVEL, 0x00);
        true
    }

    /// Handle EIC EXTINT0 (AT86RF233 IRQ) at highest priority.
    pub fn on_trx_irq(&mut self, arbiter: &mut DualRadioArbiter) -> RadioEvent {
        let irq_us = tc5_now_us64();
        let irq = self.read_reg(REG_IRQ_STATUS);
        self.handle_irq_status(arbiter, irq, irq_us)
    }

    fn handle_irq_status(
        &mut self,
        arbiter: &mut DualRadioArbiter,
        irq: u8,
        irq_us: u64,
    ) -> RadioEvent {
        #[cfg(feature = "early-rx")]
        {
            if irq & IRQ_TRX_END != 0 {
                self.cancel_overlap();
            } else if irq & IRQ_RX_START != 0 && matches!(self.mode, RadioMode::RxListening) {
                self.plan_overlap(irq_us);
            }
        }
        if (irq & IRQ_CCA_ED_DONE) != 0 {
            match self.mode {
                RadioMode::EnergyScan {
                    channel,
                    restore_channel,
                } => {
                    let ed = self.read_reg(REG_PHY_ED_LEVEL);
                    let max_rssi = RSSI_BASE_DBM.saturating_add(ed.min(84) as i8);
                    self.set_channel(restore_channel);
                    self.enter_rx_on();
                    return RadioEvent::EnergyScanDone { channel, max_rssi };
                }
                RadioMode::TxCcaWait => {
                    tc4_stop();
                    // If a frame ALSO finished receiving in the same IRQ, service RX first!
                    if (irq & IRQ_TRX_END) != 0 {
                        return self.handle_rx_complete(arbiter, true, irq_us);
                    }
                    let st = self.read_reg(REG_TRX_STATUS);
                    let clear = (st & 0x40) != 0; // CCA_STATUS: 1 = idle
                    return self.handle_cca_result(clear);
                }
                _ => {}
            }
        }

        if (irq & IRQ_TRX_END) == 0 {
            return RadioEvent::None;
        }

        match self.mode {
            RadioMode::RxListening => self.handle_rx_complete(arbiter, false, irq_us),
            RadioMode::TxScheduled | RadioMode::TxBackoff | RadioMode::TxCcaWait => {
                // Incoming frame arrived during scheduled wait / CSMA backoff / CCA wait:
                // ACK & deliver it, then cleanly resume our queued TX!
                tc4_stop();
                self.handle_rx_complete(arbiter, true, irq_us)
            }
            RadioMode::SendingAck {
                deliver_zigbee,
                deliver_thread,
                resume_tx,
            } => {
                if resume_tx {
                    self.write_reg(REG_TRX_STATE, TRX_CMD_RX_ON);
                    self.mode = RadioMode::TxBackoff;
                    tc4_start_oneshot_us(192);
                } else {
                    self.enter_rx_on();
                }
                RadioEvent::RxDelivered {
                    zigbee: deliver_zigbee,
                    thread: deliver_thread,
                }
            }
            RadioMode::TxSending => {
                if !self.tx.req.ack_requested {
                    self.enter_rx_on();
                    self.tx_confirm =
                        TxConfirm::simple(self.tx.req.owner, self.tx.req.token, TxStatus::Ok);
                    return RadioEvent::TxDone;
                }
                self.write_reg(REG_TRX_STATE, TRX_CMD_RX_ON);
                self.mode = RadioMode::TxWaitAck;
                tc4_start_oneshot_us(ACK_TIMEOUT_US);
                RadioEvent::None
            }
            RadioMode::TxWaitAck => {
                if !self.download_rx_into_buf(irq_us) {
                    return RadioEvent::None;
                }
                if let Ok(ahdr) = MacHeader::parse(self.rx_buf.as_slice()) {
                    if ahdr.fcf.frame_type == FrameType::Ack && ahdr.seq == self.tx.expected_seq {
                        tc4_stop();
                        self.enter_rx_on();
                        self.tx_confirm.owner = self.tx.req.owner;
                        self.tx_confirm.token = self.tx.req.token;
                        self.tx_confirm.status = TxStatus::Ok;
                        self.tx_confirm.ack_frame_pending = ahdr.fcf.frame_pending;
                        self.tx_confirm.ack_rssi = self.rx_buf.rssi;
                        self.tx_confirm.ack_lqi = self.rx_buf.lqi;
                        let copy_len =
                            (self.rx_buf.len as usize).min(self.tx_confirm.ack_psdu.len());
                        self.tx_confirm.ack_psdu[..copy_len]
                            .copy_from_slice(&self.rx_buf.psdu[..copy_len]);
                        self.tx_confirm.ack_len = copy_len as u8;
                        return RadioEvent::TxDone;
                    } else if ahdr.fcf.frame_type != FrameType::Ack && !ahdr.fcf.ack_request {
                        // Preserve concurrent broadcast/non-ACK frames (e.g. MLE Advertisements)
                        // arriving during the 900 us ACK wait window without disturbing TxWaitAck!
                        let rx_dec = unsafe { self.rx_dec.assume_init_mut() };
                        arbiter.process_rx_header_into_at_rf(
                            self.rx_buf.as_slice(),
                            self.rx_buf.timestamp_us as u32,
                            self.rx_buf.lqi,
                            self.rx_buf.rssi,
                            rx_dec,
                        );
                        if rx_dec.deliver_zigbee || rx_dec.deliver_thread {
                            return RadioEvent::RxDelivered {
                                zigbee: rx_dec.deliver_zigbee,
                                thread: rx_dec.deliver_thread,
                            };
                        }
                    }
                }
                RadioEvent::None
            }
            _ => RadioEvent::None,
        }
    }

    #[cfg(feature = "early-rx")]
    fn cancel_overlap(&mut self) {
        if self.overlap.take().is_some() {
            tc5_cancel_rx_compare();
        }
    }

    #[cfg(feature = "early-rx")]
    fn plan_overlap(&mut self, rx_start_us: u64) {
        self.cancel_overlap();
        // Re-reading at TRX_END is safe for data integrity but can be too late
        // to ACK. Fail closed to regular RX after repeated real FIFO failures.
        if self.overlap_failure_streak >= 4 {
            return;
        }
        if self.read_reg(REG_TRX_STATUS) & 0x1f != STATE_BUSY_RX {
            return;
        }
        // Datasheet §6.3.3: SRAM[0] is the PHR and can be read after RX_START
        // without releasing Dynamic Frame Buffer Protection.
        spi_cs_low();
        let _ = spi_xfer(CMD_SRAM_READ);
        let _ = spi_xfer(0);
        let phr = spi_xfer(0);
        spi_cs_high();
        if let Some(plan) = Overlap::new(phr, rx_start_us) {
            if tc5_arm_rx_compare(plan.begin_us) {
                self.overlap = Some(plan);
                self.overlap_diag[0] = self.overlap_diag[0].wrapping_add(1);
            }
        }
    }

    /// Run one bounded live FIFO transaction at TC5 CC1. No SPI ownership
    /// spans handlers; all other SPI users are below this priority or peers.
    #[cfg(feature = "early-rx")]
    pub fn on_rx_overlap(&mut self, arbiter: &mut DualRadioArbiter) -> RadioEvent {
        let Some(plan) = self.overlap.take() else {
            return RadioEvent::None;
        };
        if !matches!(self.mode, RadioMode::RxListening)
            || trx_irq_pin_high()
            || self.read_reg(REG_TRX_STATUS) & 0x1f != STATE_BUSY_RX
        {
            self.overlap_fallback(6);
            return RadioEvent::None;
        }
        let now = tc5_now_us64();
        if !plan.useful_now(now) {
            self.overlap_fallback(7);
            return RadioEvent::None;
        }
        self.overlap_diag[1] = self.overlap_diag[1].wrapping_add(1);
        self.overlap_diag[4] = self.overlap_diag[4].max((plan.expected_end_us - now) as u32);
        let stop_at = plan.expected_end_us.wrapping_add(64) as u16;
        let prefix = plan.prefix_len(now);
        spi_cs_low();
        let _ = spi_xfer(CMD_FB_READ);
        let candidate = (|| {
            let phr = spi_read_live_octet(stop_at).ok_or(8usize)?;
            if phr != plan.len {
                self.overlap_diag[14] = (u32::from(plan.len) << 8) | u32::from(phr);
                return Err(9);
            }
            let buf = &mut self.rx_buf.psdu[..usize::from(plan.len)];
            let mut crc = 0;
            spi_read_buf_observe(&mut buf[..prefix], |b| crc = fcs_octet(crc, b));
            for (i, b) in buf[prefix..].iter_mut().enumerate() {
                let Some(octet) = spi_read_live_octet(stop_at) else {
                    self.overlap_diag[14] =
                        (1 << 31) | (u32::from(plan.len) << 8) | (prefix + i) as u32;
                    return Err(10);
                };
                *b = octet;
                crc = fcs_octet(crc, octet);
            }
            // §11.7: LQI, ED and RX_STATUS are appended, not paced by FBE.
            let lqi = spi_xfer(0);
            let ed = spi_xfer(0);
            let status = spi_xfer(0);
            if status & 0x80 == 0 {
                return Err(11);
            }
            if crc != 0 {
                return Err(12);
            }
            Ok((lqi, ed))
        })();
        spi_cs_high();
        let (lqi, ed) = match candidate {
            Ok(metadata) => metadata,
            Err(reason) => {
                // Leave radio IRQ bits intact and retry via the normal EIC path.
                self.overlap_fallback(reason);
                return RadioEvent::None;
            }
        };
        let irq = self.read_reg(REG_IRQ_STATUS);
        let now = tc5_now_us64();
        if irq & (IRQ_TRX_END | IRQ_RX_START) != IRQ_TRX_END {
            self.overlap_diag[15] = u32::from(irq);
            self.overlap_fallback(13);
            return self.handle_irq_status(arbiter, irq, now);
        }
        self.overlap_diag[2] = self.overlap_diag[2].wrapping_add(1);
        self.overlap_failure_streak = 0;
        self.overlap_diag[5] =
            self.overlap_diag[5].max(now.saturating_sub(plan.expected_end_us) as u32);
        self.set_rx_metadata(plan.len, lqi, ed, plan.rx_start_us.saturating_sub(32));
        self.finish_loaded_rx(arbiter, false, Some(plan.expected_end_us))
    }

    #[cfg(feature = "early-rx")]
    fn overlap_fallback(&mut self, reason: usize) {
        self.overlap_diag[3] = self.overlap_diag[3].wrapping_add(1);
        self.overlap_diag[reason] = self.overlap_diag[reason].wrapping_add(1);
        if reason >= 8 {
            self.overlap_failure_streak = self.overlap_failure_streak.saturating_add(1);
        }
    }

    /// Handle TC4 one-shot timer IRQ (timed TX wakeup, non-blocking CSMA CCA, or ACK timeout retry).
    pub fn on_timer_irq(&mut self) -> RadioEvent {
        match self.mode {
            #[cfg(feature = "early-rx")]
            RadioMode::AckScheduled {
                deliver_zigbee,
                deliver_thread,
            } => {
                Self::pulse_tx();
                self.mode = RadioMode::SendingAck {
                    deliver_zigbee,
                    deliver_thread,
                    resume_tx: false,
                };
                RadioEvent::None
            }
            RadioMode::TxScheduled => {
                let now = tc5_now_us64() as u32;
                let rem = self.tx.target_us.wrapping_sub(now);
                if (180..2_000_000).contains(&rem) {
                    tc4_start_oneshot_us((rem - 120).min(60_000) as u16);
                } else if self.tx.req.csma_enable {
                    self.trigger_cca_now();
                } else {
                    self.begin_tx_now();
                }
                RadioEvent::None
            }
            RadioMode::TxBackoff => {
                self.trigger_cca_now();
                RadioEvent::None
            }
            RadioMode::TxCcaWait => {
                let st = self.read_reg(REG_TRX_STATUS);
                let _ = self.read_reg(REG_IRQ_STATUS);
                let clear = (st & 0x80) != 0 && (st & 0x40) != 0;
                self.handle_cca_result(clear)
            }
            RadioMode::TxWaitAck => {
                if self.tx.retries_left > 0 {
                    self.tx.retries_left -= 1;
                    self.tx.nb = 0;
                    self.tx.be = 3;
                    if self.tx.req.csma_enable {
                        self.mode = RadioMode::TxBackoff;
                        tc4_start_oneshot_us(320);
                    } else {
                        self.begin_tx_now();
                    }
                    RadioEvent::None
                } else {
                    self.enter_rx_on();
                    self.tx_confirm =
                        TxConfirm::simple(self.tx.req.owner, self.tx.req.token, TxStatus::NoAck);
                    RadioEvent::TxDone
                }
            }
            _ => RadioEvent::None,
        }
    }
}

/// Helper to read the protocol owner of a `RadioEvent` if needed.
#[allow(dead_code)]
pub fn confirm_owner(c: &TxConfirm) -> ProtocolId {
    c.owner
}
