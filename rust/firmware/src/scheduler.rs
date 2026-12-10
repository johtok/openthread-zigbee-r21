//! RTIC v2 on ARMv6-M: radio (3) > USB/Spinel (2) > Zigbee (1) > idle.
//! EVSYS and SERCOM0 are software-pended vectors; their peripherals are unused.

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

use cortex_m::peripheral::NVIC;
use dual_radio::{
    DualRadioArbiter, MacKeySet, PanConfig, ProtocolId, RxFrame, TxConfirm, TxRequest, ZigbeeRadio,
    ZigbeeStage, DEFAULT_CHANNEL, TDM_DWELL_US,
};
use heapless::Deque;
use rtic::Mutex;
use spinel_rcp::hdlc::{MAX_HDLC_FRAME, MAX_SPINEL_FRAME};
use spinel_rcp::{
    RadioProperties, SpinelRcp, PROP_PHY_RSSI, PROP_RCP_TIMESTAMP, PROP_VENDOR_DIAG, STATUS_OK,
};
use usb_device::{bus::UsbBusAllocator, prelude::*};
use usbd_serial::CdcAcmClass;
use zigbee_ncp::nv::NV_NUM_SLOTS;
use zigbee_ncp::slip::{MAX_DECONZ_FRAME, MAX_SLIP_FRAME};
use zigbee_ncp::ZigbeeNcp;

use crate::at86rf233::{At86rf233Driver, RadioEvent};
use crate::cdc::{ByteRing, PACKET};
use crate::pac::{wr32, Interrupt};
use crate::samr21::clocks::{init_clocks, service_watchdog, BootSnapshot};
use crate::samr21::nvm::{
    load_nv_state, read_factory_eui64_le, read_factory_usb_serial, save_nv_state, NV_IRQ_OFF_MAX_US,
};
use crate::samr21::spi_rf::{
    clear_trx_eic_flag, tc4_clear_irq, tc5_arm_compare, tc5_cancel_compare, tc5_now_us64,
    tc5_service_irq, tc5_ticks16, trx_irq_pin_high,
};
use crate::samr21::usb::Samr21UsbBus;
use crate::samr21::{system_reset, GcfResetDetector};
use crate::{
    increment, init_or_read_panic_count, measure_stack_free_bytes, pack_diag_snapshot,
    paint_stack_canary, HEALTH_STATS,
};

const RADIO_Q_CAP: usize = 8;
const SCB_SCR: usize = 0xE000_ED10;
const SLEEPONEXIT: u32 = 1 << 1;

static SECONDS: AtomicU32 = AtomicU32::new(0); // written only by TC5
static NV_WAKE: AtomicBool = AtomicBool::new(false); // idle consumes under the Zigbee lock
static TDM_RETRY: AtomicBool = AtomicBool::new(false); // TC5 overflow fallback if compare programming failed
static TDM_MATCHED: AtomicBool = AtomicBool::new(false);
static TDM_COMPARE_IRQS: AtomicU32 = AtomicU32::new(0);
static TH_TX_HIGH_WATER: AtomicU32 = AtomicU32::new(0);
static TH_TX_DROPS: AtomicU32 = AtomicU32::new(0);
// Publishers are radio-tier IRQs (all one priority), or hold the radio ceiling.
// Readers remember the sequence they observed, never clear a producer's flag.
static TH_RADIO_WORK: AtomicU32 = AtomicU32::new(0);
static ZB_RADIO_WORK: AtomicU32 = AtomicU32::new(0);

fn wake_thread_radio() {
    increment(&TH_RADIO_WORK);
    NVIC::pend(Interrupt::EVSYS);
}

fn wake_zigbee_radio() {
    increment(&ZB_RADIO_WORK);
    NVIC::pend(Interrupt::SERCOM0);
}

fn wake_idle() {
    unsafe { wr32(SCB_SCR, 0) };
}

pub struct Radio {
    drv: At86rf233Driver,
    arb: DualRadioArbiter,
    zb_rx: Deque<RxFrame, RADIO_Q_CAP>,
    th_rx: Deque<RxFrame, RADIO_Q_CAP>,
    zb_done: Deque<TxConfirm, RADIO_Q_CAP>,
    th_done: Deque<TxConfirm, RADIO_Q_CAP>,
    scan_done: Option<(u8, i8)>,
    tdm_deadline: Option<u64>,
    lock_calls: u32,
    lock_max_us: u16,
    event_high_water: [u8; 4],
    event_drops: u32,
    tx_drops: u32,
}

impl Radio {
    const fn new() -> Self {
        Self {
            drv: At86rf233Driver::new_zeroed(),
            arb: DualRadioArbiter::new_zeroed(),
            zb_rx: Deque::new(),
            th_rx: Deque::new(),
            zb_done: Deque::new(),
            th_done: Deque::new(),
            scan_done: None,
            tdm_deadline: None,
            lock_calls: 0,
            lock_max_us: 0,
            event_high_water: [0; 4],
            event_drops: 0,
            tx_drops: 0,
        }
    }

    fn record(&mut self, event: RadioEvent, was_idle: bool) {
        // A Zigbee-only immediate ACK may complete without a Thread RX or TX
        // event. Pending scans, queued TX and deferred TDM still need this edge.
        let mut service_thread = !was_idle && self.drv.is_idle_rx();
        match event {
            RadioEvent::None => {}
            RadioEvent::RxDelivered { zigbee, thread } => {
                if zigbee {
                    let dropped = self.zb_rx.push_back(self.drv.rx_buf).is_err();
                    self.track_event(0, self.zb_rx.len(), dropped);
                    wake_zigbee_radio();
                }
                if thread {
                    let dropped = self.th_rx.push_back(self.drv.rx_buf).is_err();
                    self.track_event(1, self.th_rx.len(), dropped);
                    service_thread = true;
                }
            }
            RadioEvent::TxDone => {
                let c = self.drv.tx_confirm;
                match c.owner {
                    ProtocolId::Zigbee => {
                        let dropped = self.zb_done.push_back(c).is_err();
                        self.track_event(2, self.zb_done.len(), dropped);
                        wake_zigbee_radio();
                    }
                    ProtocolId::Thread => {
                        let dropped = self.th_done.push_back(c).is_err();
                        self.track_event(3, self.th_done.len(), dropped);
                    }
                }
                // Shared TX engine may now be able to launch a pending TX or scan.
                service_thread = true;
            }
            RadioEvent::EnergyScanDone { channel, max_rssi } => {
                self.scan_done = Some((channel, max_rssi));
                service_thread = true;
            }
        }
        if service_thread {
            wake_thread_radio();
        }
    }

    fn track_event(&mut self, idx: usize, depth: usize, dropped: bool) {
        self.event_high_water[idx] = self.event_high_water[idx].max(depth as u8);
        self.event_drops = self.event_drops.wrapping_add(u32::from(dropped));
    }

    fn enqueue(&mut self, req: TxRequest) -> bool {
        let ok = self.arb.enqueue_tx(req).is_ok();
        self.tx_drops = self.tx_drops.wrapping_add(u32::from(!ok));
        ok
    }

    // Run in the USB/Thread worker at configuration changes, match IRQs, and
    // radio-ready edges. A busy radio defers a due switch until it can listen.
    fn service_tdm(&mut self) {
        if !self.arb.has_channel_conflict() {
            if self.tdm_deadline.take().is_some() {
                tc5_cancel_compare();
                TDM_RETRY.store(false, Relaxed);
                TDM_MATCHED.store(false, Relaxed);
            }
            return;
        }
        let mut now = tc5_now_us64();
        if let Some(deadline) = self.tdm_deadline {
            if (now < deadline && !TDM_MATCHED.load(Relaxed)) || !self.drv.is_idle_rx() {
                return;
            }
            // CC0 can be ahead of the read-synchronized COUNT snapshot by a tick.
            now = now.max(deadline);
            self.arb.tdm_tick(now);
        }
        let deadline = now + TDM_DWELL_US;
        self.tdm_deadline = Some(deadline);
        TDM_MATCHED.store(false, Relaxed);
        TDM_RETRY.store(!tc5_arm_compare(deadline), Relaxed);
    }

    fn kick_tx(&mut self) {
        if self.drv.is_idle_rx() {
            self.drv.set_tx_power_dbm(self.arb.tx_power_dbm);
            self.drv.set_cca_threshold_dbm(self.arb.cca_threshold_dbm);
            self.drv.set_channel(self.arb.active_channel);
            if let Some(req) = self.arb.dequeue_next_tx() {
                let _ = self.drv.start_tx(req);
            }
        }
    }
}

pub struct Bridge {
    rx: ByteRing<512>,
    tx: ByteRing<1024>,
}

impl Bridge {
    const fn new() -> Self {
        Self {
            rx: ByteRing::new(),
            tx: ByteRing::new(),
        }
    }
}

struct Thread {
    spinel: SpinelRcp,
    mac_keys: MacKeySet,
    tx: ByteRing<1024>,
    input: [u8; MAX_SPINEL_FRAME],
    output: [u8; MAX_HDLC_FRAME],
    scan_output: [u8; MAX_HDLC_FRAME],
    seen_radio_work: u32,
}

impl Thread {
    const fn new() -> Self {
        Self {
            spinel: SpinelRcp::new_zeroed(),
            mac_keys: MacKeySet::empty(),
            tx: ByteRing::new(),
            input: [0; MAX_SPINEL_FRAME],
            output: [0; MAX_HDLC_FRAME],
            scan_output: [0; MAX_HDLC_FRAME],
            seen_radio_work: 0,
        }
    }
}

pub struct Zigbee {
    ncp: ZigbeeNcp,
    stage: ZigbeeStage,
    input: [u8; MAX_DECONZ_FRAME],
    output: [u8; MAX_SLIP_FRAME],
    last_tick: u32,
    seen_radio_work: u32,
}

impl Zigbee {
    const fn new() -> Self {
        Self {
            ncp: ZigbeeNcp::new_zeroed(),
            stage: ZigbeeStage::new_zeroed(),
            input: [0; MAX_DECONZ_FRAME],
            output: [0; MAX_SLIP_FRAME],
            last_tick: 0,
            seen_radio_work: 0,
        }
    }
}

struct Usb {
    cdc0: CdcAcmClass<'static, Samr21UsbBus>,
    cdc1: CdcAcmClass<'static, Samr21UsbBus>,
    dev: UsbDevice<'static, Samr21UsbBus>,
    gcf0: GcfResetDetector,
    gcf1: GcfResetDetector,
    zlp0: bool,
    zlp1: bool,
}

// Instrument only lower-priority locks that can delay EIC/TC4. Sampling runs
// under the same ceiling, so USB preemption cannot inflate the measurement.
#[inline]
fn radio_lock<T>(
    radio: &mut impl Mutex<T = &'static mut Radio>,
    f: impl FnOnce(&mut Radio) -> T,
) -> T {
    radio.lock(|r| {
        let start = tc5_ticks16();
        let out = f(r);
        r.lock_max_us = r.lock_max_us.max(tc5_ticks16().wrapping_sub(start));
        r.lock_calls = r.lock_calls.wrapping_add(1);
        out
    })
}

fn sync_zigbee(stage: &mut ZigbeeStage, radio: &mut impl Mutex<T = &'static mut Radio>) {
    radio_lock(radio, |r| {
        let pan = &stage.pan;
        let prev_ch = r.arb.zigbee.requested_channel;
        let prev_en = r.arb.zigbee.enabled;
        r.arb.zigbee.enabled = pan.enabled;
        r.arb.zigbee.promiscuous = pan.promiscuous;
        r.arb.zigbee.pan_id = pan.pan_id;
        r.arb.zigbee.short_addr = pan.short_addr;
        r.arb.zigbee.ext_addr_le = pan.ext_addr_le;
        r.arb.zigbee.src_match = pan.src_match.clone();
        let channel_changed = pan.enabled
            && (!prev_en || pan.requested_channel != prev_ch)
            && r.arb.set_channel(ProtocolId::Zigbee, pan.requested_channel);
        if r.arb.has_channel_conflict() != r.tdm_deadline.is_some() {
            wake_thread_radio();
        }
        let mut queued = false;
        while let Some(req) = stage.pop_tx() {
            queued |= r.enqueue(req);
        }
        if queued || channel_changed {
            r.kick_tx();
        }
    });
}

#[inline(never)]
fn spinel_control(
    th: &mut Thread,
    len: usize,
    radio: &mut impl Mutex<T = &'static mut Radio>,
    panic_count: u32,
) -> (Option<usize>, bool) {
    let frame = &th.input[..len];
    if let Some((tid, prop)) = SpinelRcp::get_request(frame) {
        let properties = if SpinelRcp::get_needs_radio(prop) {
            radio_lock(radio, |r| RadioProperties::from(&r.arb))
        } else {
            RadioProperties::default()
        };
        if prop == PROP_PHY_RSSI {
            if let Some(rssi) = radio_lock(radio, |r| r.drv.sample_live_rssi_dbm()) {
                th.spinel.set_last_rssi(rssi);
            }
        } else if prop == PROP_VENDOR_DIAG {
            let stats = radio_lock(radio, |r| r.arb.stats);
            pack_diag_snapshot(&mut th.spinel.diag_snapshot, panic_count, stats);
        }
        let now = if prop == PROP_RCP_TIMESTAMP {
            tc5_now_us64()
        } else {
            0
        };
        return (
            th.spinel
                .reply_get(tid, prop, properties, now, &mut th.output),
            false,
        );
    }
    if let Some((tid, result)) = SpinelRcp::prepare_mac_key_update(frame) {
        let status = match result {
            Ok(keys) => {
                radio_lock(radio, |r| r.arb.thread.mac_keys = keys);
                th.mac_keys = keys;
                STATUS_OK
            }
            Err(status) => status,
        };
        return (th.spinel.finish_status(tid, status, &mut th.output), false);
    }
    let now = tc5_now_us64();
    let reply = radio_lock(radio, |r| {
        th.spinel
            .handle_spinel_frame(frame, &mut r.arb, now, &mut th.output)
    });
    (reply, true)
}

fn service_usb_thread(
    usb: &mut Usb,
    th: &mut Thread,
    bridge: &mut Bridge,
    radio: &mut impl Mutex<T = &'static mut Radio>,
    panic_count: u32,
) {
    let was_configured = usb.dev.state() == UsbDeviceState::Configured;
    usb.dev.poll(&mut [&mut usb.cdc0, &mut usb.cdc1]);
    let configured = usb.dev.state() == UsbDeviceState::Configured;
    if was_configured && !configured {
        usb.gcf0.reset();
        usb.gcf1.reset();
    }
    if usb.dev.state() == UsbDeviceState::Default {
        // A bus reset discarded the IN banks; suspend alone does not.
        usb.zlp0 = false;
        usb.zlp1 = false;
    }

    let mut packet = [0; PACKET];
    for _ in 0..4 {
        if bridge.rx.free() < PACKET {
            // Silence only CDC0 OUT. Leave its received bank full (host NAK)
            // and keep Thread, CDC0 IN, and control interrupts enabled.
            Samr21UsbBus::set_out_irq(usb.cdc0.read_ep().address(), false);
            NVIC::pend(Interrupt::SERCOM0);
            break;
        }
        Samr21UsbBus::set_out_irq(usb.cdc0.read_ep().address(), true);
        let Ok(n) = usb.cdc0.read_packet(&mut packet) else {
            break;
        };
        for &b in &packet[..n] {
            if usb.gcf0.feed(b) {
                system_reset();
            }
        }
        if n != 0 {
            bridge.rx.push(&packet[..n]);
            NVIC::pend(Interrupt::SERCOM0);
        }
    }

    let mut phy_may_have_changed = false;
    for _ in 0..4 {
        let Ok(n) = usb.cdc1.read_packet(&mut packet) else {
            break;
        };
        for &b in &packet[..n] {
            if usb.gcf1.feed(b) {
                system_reset();
            }
            let Some(len) = th.spinel.decode_byte(b, &mut th.input) else {
                continue;
            };
            let frame = &th.input[..len];
            let reply = if SpinelRcp::is_stream_raw_tx(frame) {
                // Reserve the counter before crypto, shared with enhanced ACKs.
                let (enabled, ext_le, fc) = radio_lock(radio, |r| {
                    let pan = &mut r.arb.thread;
                    let fc = pan.mac_frame_counter;
                    pan.mac_frame_counter = fc.wrapping_add(1);
                    (pan.enabled, pan.ext_addr_le, fc)
                });
                match th.spinel.prepare_stream_raw_tx(
                    frame,
                    enabled,
                    &th.mac_keys,
                    ext_le,
                    fc,
                    &mut th.output,
                ) {
                    Ok((req, _, prep)) => {
                        let ok = radio_lock(radio, |r| {
                            let queued = r.enqueue(req);
                            if queued {
                                r.kick_tx();
                            }
                            queued
                        });
                        th.spinel.commit_stream_raw_tx(prep, ok, &mut th.output)
                    }
                    Err(reply) => reply,
                }
            } else {
                let (reply, phy_changed) = spinel_control(th, len, radio, panic_count);
                phy_may_have_changed |= phy_changed;
                reply
            };
            if let Some(n) = reply {
                th.tx.push(&th.output[..n]);
            }
        }
    }

    let radio_sequence = TH_RADIO_WORK.load(Relaxed);
    let radio_notified = radio_sequence != th.seen_radio_work;
    if radio_notified {
        th.seen_radio_work = radio_sequence;
        for _ in 0..RADIO_Q_CAP {
            let Some(frame) = radio_lock(radio, |r| r.th_rx.pop_front()) else {
                break;
            };
            if let Some(n) = th.spinel.on_rx_frame(&frame, &mut th.output) {
                th.tx.push(&th.output[..n]);
            }
        }
        for _ in 0..RADIO_Q_CAP {
            let Some(c) = radio_lock(radio, |r| r.th_done.pop_front()) else {
                break;
            };
            if let Some(n) = th.spinel.on_tx_done(&c, &mut th.output) {
                th.tx.push(&th.output[..n]);
            }
        }
        if let Some((ch, rssi)) = radio_lock(radio, |r| r.scan_done.take()) {
            let (n1, n2) =
                th.spinel
                    .on_energy_scan_done(ch, rssi, &mut th.output, &mut th.scan_output);
            th.tx.push(&th.output[..n1]);
            th.tx.push(&th.scan_output[..n2]);
        }
    }
    if radio_notified || phy_may_have_changed {
        let pending_scan = th.spinel.pending_energy_scan;
        let started_scan = radio_lock(radio, |r| {
            r.service_tdm();
            r.drv.set_tx_power_dbm(r.arb.tx_power_dbm);
            r.drv.set_cca_threshold_dbm(r.arb.cca_threshold_dbm);
            if !r.drv.is_idle_rx() {
                return false;
            }
            if let Some(scan) = pending_scan {
                return r.drv.start_energy_scan(scan.channel);
            }
            r.kick_tx();
            false
        });
        if started_scan {
            th.spinel.pending_energy_scan = None;
        }
    }
    TH_TX_HIGH_WATER.store(u32::from(th.tx.high_water), Relaxed);
    TH_TX_DROPS.store(th.tx.drops, Relaxed);

    if configured {
        if bridge
            .tx
            .flush(&mut usb.zlp0, |p| usb.cdc0.write_packet(p).ok())
        {
            increment(&HEALTH_STATS.zlp_sent);
        }
        if th
            .tx
            .flush(&mut usb.zlp1, |p| usb.cdc1.write_packet(p).ok())
        {
            increment(&HEALTH_STATS.zlp_sent);
        }
    }
}

#[rtic::app(device = crate::pac)]
mod app {
    use super::*;

    #[shared]
    struct Shared {
        // init-local statics returned by reference: no large structs on the stack.
        radio: &'static mut Radio,
        zigbee: &'static mut Zigbee,
        bridge: &'static mut Bridge,
        #[lock_free]
        th: &'static mut Thread,
        #[lock_free]
        usb: Usb,
        #[lock_free]
        usb_panic_count: u32,
    }

    #[local]
    struct Local {
        nv_slot: usize,
        zb_panic_count: u32,
    }

    #[init(local = [
        radio: Radio = Radio::new(),
        th: Thread = Thread::new(),
        zigbee: Zigbee = Zigbee::new(),
        bridge: Bridge = Bridge::new(),
        bus: MaybeUninit<UsbBusAllocator<Samr21UsbBus>> = MaybeUninit::uninit(),
        serial_bytes: [u8; 9] = [0; 9],
    ])]
    fn init(cx: init::Context) -> (Shared, Local) {
        unsafe { paint_stack_canary() };
        let _boot_snap = unsafe { BootSnapshot::capture() };
        let panic_count = init_or_read_panic_count();
        service_watchdog();
        let _clocks_ok = init_clocks();
        let eui = read_factory_eui64_le();
        *cx.local.serial_bytes = read_factory_usb_serial();
        let serial = core::str::from_utf8(cx.local.serial_bytes).unwrap_or("DE0000001");
        let (nv, nv_slot) =
            load_nv_state().map_or((None, NV_NUM_SLOTS - 1), |(nv, slot)| (Some(nv), slot));
        let channel = nv.map_or(DEFAULT_CHANNEL, |nv| nv.channel);
        let (radio, th, zigbee) = (cx.local.radio, cx.local.th, cx.local.zigbee);
        radio.arb.set_factory_eui64(eui);
        radio.arb.set_channel(ProtocolId::Zigbee, channel);
        zigbee.ncp.init_in_place(eui, nv);
        zigbee.stage.pan = PanConfig::new(eui);
        zigbee.stage.set_zigbee_channel(channel);
        th.spinel.init_eui64(radio.arb.thread.ext_addr_le);
        let n = th.spinel.encode_reset_indication(0, false, &mut th.output);
        th.tx.push(&th.output[..n]);

        let bus = cx
            .local
            .bus
            .write(UsbBusAllocator::new(Samr21UsbBus::new()));
        let mut cdc0 = CdcAcmClass::new(bus, PACKET as u16);
        let mut cdc1 = CdcAcmClass::new(bus, PACKET as u16);
        let mut dev = UsbDeviceBuilder::new(bus, UsbVidPid(0x1cf1, 0x0030))
            .strings(&[StringDescriptors::default()
                .manufacturer("dresden elektronik ingenieurtechnik GmbH")
                .product("ConBee II DualProto (Zigbee+Thread)")
                .serial_number(serial)])
            .unwrap()
            .max_packet_size_0(PACKET as u8)
            .unwrap()
            .composite_with_iads()
            .build();
        let mut gcf0 = GcfResetDetector::new();
        let mut gcf1 = GcfResetDetector::new();
        let mut buf = [0; PACKET];
        loop {
            service_watchdog();
            dev.poll(&mut [&mut cdc0, &mut cdc1]);
            if dev.state() == UsbDeviceState::Configured {
                break;
            }
            for (port, gcf) in [(&mut cdc0, &mut gcf0), (&mut cdc1, &mut gcf1)] {
                if let Ok(n) = port.read_packet(&mut buf) {
                    for &b in &buf[..n] {
                        if gcf.feed(b) {
                            system_reset();
                        }
                    }
                }
            }
        }
        radio.drv.init_hardware(channel);
        NV_WAKE.store(zigbee.ncp.nv_dirty, Relaxed);
        wake_thread_radio(); // Apply initial PHY settings on the boot dispatch.
        (
            Shared {
                radio,
                zigbee,
                bridge: cx.local.bridge,
                th,
                usb: Usb {
                    cdc0,
                    cdc1,
                    dev,
                    gcf0,
                    gcf1,
                    zlp0: false,
                    zlp1: false,
                },
                usb_panic_count: panic_count,
            },
            Local {
                nv_slot,
                zb_panic_count: panic_count,
            },
        )
    }

    #[task(binds = EIC, priority = 3, shared = [radio])]
    fn radio_irq(mut cx: radio_irq::Context) {
        increment(&HEALTH_STATS.eic_irqs);
        cx.shared.radio.lock(|r| {
            for _ in 0..4 {
                clear_trx_eic_flag();
                let was_idle = r.drv.is_idle_rx();
                let ev = r.drv.on_trx_irq(&mut r.arb);
                r.record(ev, was_idle);
                if !trx_irq_pin_high() {
                    break;
                }
            }
        });
    }

    #[task(binds = TC4, priority = 3, shared = [radio])]
    fn radio_timer(mut cx: radio_timer::Context) {
        tc4_clear_irq();
        cx.shared.radio.lock(|r| {
            let was_idle = r.drv.is_idle_rx();
            let ev = r.drv.on_timer_irq();
            r.record(ev, was_idle);
        });
    }

    #[task(binds = TC5, priority = 3, shared = [radio], local = [phase_us: u32 = 0])]
    fn clock(cx: clock::Context) {
        let (overflow, compare, _prefetch) = tc5_service_irq();
        #[cfg(feature = "early-rx")]
        if _prefetch {
            let mut radio = cx.shared.radio;
            radio.lock(|r| {
                let was_idle = r.drv.is_idle_rx();
                let event = r.drv.on_rx_overlap(&mut r.arb);
                r.record(event, was_idle);
            });
        }
        if compare {
            TDM_MATCHED.store(true, Relaxed);
            increment(&TDM_COMPARE_IRQS);
        }
        if compare || (overflow && TDM_RETRY.load(Relaxed)) {
            wake_thread_radio();
        }
        if !overflow {
            return;
        }
        *cx.local.phase_us += 65_536;
        if *cx.local.phase_us >= 1_000_000 {
            *cx.local.phase_us -= 1_000_000;
            increment(&SECONDS);
            NVIC::pend(Interrupt::SERCOM0);
            wake_idle();
        }
    }

    #[task(binds = USB, priority = 2, shared = [usb, th, bridge, radio, usb_panic_count])]
    fn usb_irq(mut cx: usb_irq::Context) {
        increment(&HEALTH_STATS.usb_irqs);
        cx.shared.bridge.lock(|bridge| {
            service_usb_thread(
                cx.shared.usb,
                cx.shared.th,
                bridge,
                &mut cx.shared.radio,
                *cx.shared.usb_panic_count,
            )
        });
    }

    #[task(binds = EVSYS, priority = 2, shared = [usb, th, bridge, radio, usb_panic_count])]
    fn thread_work(mut cx: thread_work::Context) {
        cx.shared.bridge.lock(|bridge| {
            service_usb_thread(
                cx.shared.usb,
                cx.shared.th,
                bridge,
                &mut cx.shared.radio,
                *cx.shared.usb_panic_count,
            )
        });
    }

    #[task(binds = SERCOM0, priority = 1, shared = [zigbee, bridge, radio], local = [zb_panic_count])]
    fn zigbee_work(mut cx: zigbee_work::Context) {
        // Zigbee's ceiling is 1 (only idle also uses this state), so USB
        // and radio can preempt this closure, including all Zigbee crypto.
        cx.shared.zigbee.lock(|z| {
            let second = SECONDS.load(Relaxed);
            while z.last_tick != second {
                z.last_tick = z.last_tick.wrapping_add(1);
                z.ncp.tick_1s(&mut z.stage);
                sync_zigbee(&mut z.stage, &mut cx.shared.radio);
            }

            let mut chunk = [0; PACKET];
            let mut drained = false;
            let mut queued = false;
            for _ in 0..8 {
                let n = cx.shared.bridge.lock(|b| b.rx.pop(&mut chunk));
                if n == 0 {
                    break;
                }
                drained = true;
                for &byte in &chunk[..n] {
                    let Some(len) = z.ncp.decode_byte(byte, &mut z.input) else {
                        continue;
                    };
                    let cmd = z.input[0];
                    if len >= 8 && cmd == zigbee_ncp::CMD_READ_PARAMETER {
                        match z.input[7] {
                            zigbee_ncp::PARAM_DIAG => {
                                let stats = radio_lock(&mut cx.shared.radio, |r| r.arb.stats);
                                pack_diag_snapshot(
                                    &mut z.ncp.diag_snapshot,
                                    *cx.local.zb_panic_count,
                                    stats,
                                );
                            }
                            #[cfg(feature = "early-rx")]
                            zigbee_ncp::PARAM_RX_OVERLAP_DIAG => {
                                let words =
                                    radio_lock(&mut cx.shared.radio, |r| r.drv.overlap_diag);
                                for (dst, val) in
                                    z.ncp.rx_overlap_diag.chunks_exact_mut(4).zip(words)
                                {
                                    dst.copy_from_slice(&val.to_le_bytes());
                                }
                            }
                            zigbee_ncp::PARAM_PERF_DIAG => {
                                let (
                                    lock_calls,
                                    lock_max,
                                    events_hwm,
                                    lost_events,
                                    lost_tx,
                                    tdm_switches,
                                ) = radio_lock(&mut cx.shared.radio, |r| {
                                    (
                                        r.lock_calls,
                                        r.lock_max_us,
                                        u32::from_le_bytes(r.event_high_water),
                                        r.event_drops,
                                        r.tx_drops,
                                        r.arb.stats.tdm_switches,
                                    )
                                });
                                let (cdc_hwm, rx_drops, zb_tx_drops) = cx.shared.bridge.lock(|b| {
                                    (
                                        u32::from(b.rx.high_water)
                                            | (u32::from(b.tx.high_water) << 16),
                                        b.rx.drops,
                                        b.tx.drops,
                                    )
                                });
                                let words = [
                                    1,
                                    u32::from(lock_max),
                                    lock_calls,
                                    NV_IRQ_OFF_MAX_US.load(Relaxed),
                                    cdc_hwm,
                                    TH_TX_HIGH_WATER.load(Relaxed)
                                        | (u32::from(z.stage.tx_high_water) << 16),
                                    rx_drops,
                                    zb_tx_drops,
                                    TH_TX_DROPS.load(Relaxed),
                                    events_hwm,
                                    lost_events,
                                    lost_tx,
                                    z.stage.tx_drops,
                                    TDM_COMPARE_IRQS.load(Relaxed),
                                    tdm_switches,
                                ];
                                for (dst, val) in z.ncp.perf_diag.chunks_exact_mut(4).zip(words) {
                                    dst.copy_from_slice(&val.to_le_bytes());
                                }
                            }
                            _ => (),
                        }
                    }
                    let reply =
                        z.ncp
                            .handle_deconz_command(&z.input[..len], &mut z.stage, &mut z.output);
                    if !matches!(
                        cmd,
                        zigbee_ncp::CMD_READ_PARAMETER
                            | zigbee_ncp::CMD_VERSION
                            | zigbee_ncp::CMD_DEVICE_STATE
                    ) {
                        sync_zigbee(&mut z.stage, &mut cx.shared.radio);
                    }
                    if let Some(n) = reply {
                        cx.shared.bridge.lock(|b| b.tx.push(&z.output[..n]));
                        queued = true;
                    }
                }
            }
            let radio_sequence = ZB_RADIO_WORK.load(Relaxed);
            if radio_sequence != z.seen_radio_work {
                z.seen_radio_work = radio_sequence;
                for _ in 0..RADIO_Q_CAP {
                    let Some(f) = radio_lock(&mut cx.shared.radio, |r| r.zb_rx.pop_front()) else {
                        break;
                    };
                    z.ncp.on_rx_frame(&f, &mut z.stage);
                    sync_zigbee(&mut z.stage, &mut cx.shared.radio);
                }
                for _ in 0..RADIO_Q_CAP {
                    let Some(c) = radio_lock(&mut cx.shared.radio, |r| r.zb_done.pop_front())
                    else {
                        break;
                    };
                    z.ncp.on_tx_done_with_arbiter(&c, &mut z.stage);
                    sync_zigbee(&mut z.stage, &mut cx.shared.radio);
                }
            }
            if let Some(n) = z.ncp.poll_state_changed(&mut z.output) {
                cx.shared.bridge.lock(|b| b.tx.push(&z.output[..n]));
                queued = true;
            }
            if drained || queued {
                NVIC::pend(Interrupt::EVSYS);
            }
            if z.ncp.nv_dirty && !NV_WAKE.load(Relaxed) {
                NV_WAKE.store(true, Relaxed);
                wake_idle();
            }
        });
    }

    #[idle(shared = [radio, zigbee], local = [nv_slot])]
    fn idle(mut cx: idle::Context) -> ! {
        let mut last_tick = 0;
        loop {
            let second = SECONDS.load(Relaxed);
            let ticked = last_tick != second;
            if ticked {
                last_tick = second;
                service_watchdog();
                HEALTH_STATS
                    .stack_free_watermark_bytes
                    .store(unsafe { measure_stack_free_bytes() }, Relaxed);
            }
            if ticked || NV_WAKE.load(Relaxed) {
                let radio_idle = radio_lock(&mut cx.shared.radio, |r| r.drv.is_idle_rx());
                let nv = cx.shared.zigbee.lock(|z| {
                    NV_WAKE.store(false, Relaxed);
                    if !radio_idle || !z.ncp.nv_dirty {
                        return None;
                    }
                    z.ncp.nv.generation = z.ncp.nv.generation.wrapping_add(1);
                    z.ncp.nv_dirty = false;
                    Some(z.ncp.nv)
                });
                if let Some(nv) = nv {
                    let next = (*cx.local.nv_slot + 1) % NV_NUM_SLOTS;
                    if save_nv_state(&nv, next).is_some() {
                        *cx.local.nv_slot = next;
                    } else {
                        cx.shared.zigbee.lock(|z| z.ncp.nv_dirty = true);
                    }
                }
            }

            // PRIMASK closes the check/sleep race; enabled pending IRQs wake WFI.
            // IRQs that need Thread mode clear SLEEPONEXIT before returning.
            cortex_m::interrupt::free(|_| {
                if SECONDS.load(Relaxed) == last_tick && !NV_WAKE.load(Relaxed) {
                    unsafe { wr32(SCB_SCR, SLEEPONEXIT) };
                    increment(&HEALTH_STATS.wfi_sleeps);
                    cortex_m::asm::dsb();
                    cortex_m::asm::wfi();
                }
            });
        }
    }
}
