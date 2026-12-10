//! ConBee II RF front-end (PA/LNA RFCTRL), SERCOM4 SPI, EIC EXTINT0 (PB00),
//! and 1 us radio timers TC4 (one-shot AIFS/CSMA) & TC5 (free-running microsecond clock).

use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

use crate::pac::*;
use crate::samr21::clocks::service_watchdog;

const HW_SYNC_LIMIT: u32 = 50_000;

// PORT Group base offsets (Group 0 = PA, Group 1 = PB, Group 2 = PC, stride 0x80)
const PORT_GROUP_STRIDE: usize = 0x80;
const PORT_DIRCLR: usize = 0x04;
const PORT_DIRSET: usize = 0x08;
const PORT_OUTCLR: usize = 0x14;
const PORT_OUTSET: usize = 0x18;
const PORT_IN: usize = 0x20;
const PORT_WRCONFIG: usize = 0x28;

// RFCTRL
const RFCTRL_FECFG: usize = RFCTRL_BASE + 0x00;

// SERCOM4 SPI offsets
const S4_CTRLA: usize = SERCOM4_BASE + 0x00;
const S4_CTRLB: usize = SERCOM4_BASE + 0x04;
const S4_BAUD: usize = SERCOM4_BASE + 0x0C;
const S4_INTFLAG: usize = SERCOM4_BASE + 0x18;
const S4_SYNCBUSY: usize = SERCOM4_BASE + 0x1C;
const S4_DATA: usize = SERCOM4_BASE + 0x28;

// EIC offsets
const EIC_CTRL: usize = EIC_BASE + 0x00;
const EIC_STATUS: usize = EIC_BASE + 0x01;
const EIC_INTENSET: usize = EIC_BASE + 0x0C;
const EIC_INTFLAG: usize = EIC_BASE + 0x10;
const EIC_CONFIG0: usize = EIC_BASE + 0x18;

// TC4 & TC5 offsets (COUNT16)
const TC_CTRLA: usize = 0x00;
const TC_READREQ: usize = 0x02;
const TC_CTRLBSET: usize = 0x05;
const TC_INTENCLR: usize = 0x0C;
const TC_INTENSET: usize = 0x0D;
const TC_INTFLAG: usize = 0x0E;
const TC_STATUS: usize = 0x0F;
const TC_COUNT16: usize = 0x10;
const TC_CC0: usize = 0x18;
const TC_OVF: u8 = 1;
const TC_MC0: u8 = 1 << 4;
#[cfg(feature = "early-rx")]
const TC_MC1: u8 = 1 << 5;

fn port_wrconfig(group: usize, pin: u8, pmux: Option<u8>, input_en: bool) {
    let base = PORT_BASE + group * PORT_GROUP_STRIDE;
    let upper = pin >= 16;
    let bit = 1u32 << (if upper { pin - 16 } else { pin });
    let mut reg: u32 = (1 << 30) | bit; // WRPINCFG
    if upper {
        reg |= 1 << 31; // HWSEL
    }
    if input_en {
        reg |= 1 << 17; // INEN
    }
    if let Some(m) = pmux {
        reg |= (1 << 28) | ((m as u32 & 0x0F) << 24) | (1 << 16); // WRPMUX + PMUX + PMUXEN
    }
    unsafe { wr32(base + PORT_WRCONFIG, reg) };
}

/// Configure ConBee II Skyworks PA/LNA via `RFCTRL` (exact match to `samr21FeCtrl.c`).
pub fn init_conbee2_fe_ctrl() {
    unsafe {
        // PA08 = FECTRL0 (PMUX F = 5), PA09 = FECTRL1 (PMUX F = 5)
        wr32(
            PORT_BASE + PORT_DIRSET,
            (1 << 8) | (1 << 9) | (1 << 16) | (1 << 17),
        );
        port_wrconfig(0, 8, Some(5), false);
        port_wrconfig(0, 9, Some(5), false);
        // PA16 = PA Bypass HIGH, PA17 = PA Enable HIGH
        wr32(PORT_BASE + PORT_OUTSET, (1 << 16) | (1 << 17));
        // F0CFG = 0x03 (bits 0..1), F1CFG = 0x02 (bits 2..3) -> 0x0B
        wr16(RFCTRL_FECFG, 0x03 | (0x02 << 2));
    }
}

/// Initialize SERCOM4 SPI master (6 MHz from 12 MHz GCLK4) and AT86RF233 control GPIOs.
pub fn init_trx_spi_and_pins() {
    unsafe {
        let port_a = PORT_BASE;
        let port_b = PORT_BASE + PORT_GROUP_STRIDE;
        let port_c = PORT_BASE + 2 * PORT_GROUP_STRIDE;

        // PC19 = MISO (SERCOM4 PAD0, PMUX F=5), PC18 = SCLK (SERCOM4 PAD3, PMUX F=5)
        wr32(port_c + PORT_DIRCLR, 1 << 19);
        port_wrconfig(2, 19, Some(5), true);
        wr32(port_c + PORT_DIRSET, 1 << 18);
        port_wrconfig(2, 18, Some(5), false);

        // PB30 = MOSI (SERCOM4 PAD2, PMUX F=5)
        wr32(port_b + PORT_DIRSET, 1 << 30);
        port_wrconfig(1, 30, Some(5), false);

        // PB31 = manual SPI CS (HIGH idle)
        wr32(port_b + PORT_DIRSET, 1 << 31);
        port_wrconfig(1, 31, None, false);
        wr32(port_b + PORT_OUTSET, 1 << 31);

        // PB15 = RSTN (active low -> HIGH idle)
        wr32(port_b + PORT_DIRSET, 1 << 15);
        port_wrconfig(1, 15, None, false);
        wr32(port_b + PORT_OUTSET, 1 << 15);

        // PA20 = SLP_TR (LOW idle)
        wr32(port_a + PORT_DIRSET, 1 << 20);
        port_wrconfig(0, 20, None, false);
        wr32(port_a + PORT_OUTCLR, 1 << 20);

        // PB00 = AT86RF233 IRQ -> EIC EXTINT0 (PMUX A=0)
        wr32(port_b + PORT_DIRCLR, 1 << 0);
        port_wrconfig(1, 0, Some(0), true);

        // Reset and configure SERCOM4 SPI Master (DOPO=1 -> MOSI=PAD2, SCLK=PAD3; DIPO=0 -> MISO=PAD0)
        wr32(S4_CTRLA, 0x01); // SWRST
        for _ in 0..HW_SYNC_LIMIT {
            if (rd32(S4_CTRLA) & 0x01) == 0 && (rd32(S4_SYNCBUSY) & 0x01) == 0 {
                break;
            }
            service_watchdog();
        }

        wr8(S4_BAUD, 0x00); // 12 MHz / 2 = 6 MHz SPI clock
        wr32(S4_CTRLB, 1 << 17); // RXEN, 8-bit CHSIZE=0
        for _ in 0..HW_SYNC_LIMIT {
            if (rd32(S4_SYNCBUSY) & (1 << 2)) == 0 {
                break;
            }
            service_watchdog();
        }

        wr32(
            S4_CTRLA,
            (0x03 << 2) // MODE = SPI Master
                | (1 << 16) // DOPO = 1
                | (0 << 20) // DIPO = 0
                | (1 << 1), // ENABLE
        );
        for _ in 0..HW_SYNC_LIMIT {
            if rd32(S4_SYNCBUSY) == 0 {
                break;
            }
            service_watchdog();
        }
    }
}

/// Enable EIC EXTINT0 (PB00 rising edge) for AT86RF233 IRQ.
pub fn init_trx_eic() {
    unsafe {
        wr8(EIC_CTRL, 0x01); // SWRST
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(EIC_STATUS) & 0x80) == 0 && (rd8(EIC_CTRL) & 0x01) == 0 {
                break;
            }
            service_watchdog();
        }
        wr32(EIC_CONFIG0, 0x01); // SENSE0 = RISE (1)
        wr32(EIC_INTFLAG, 1 << 0);
        wr32(EIC_INTENSET, 1 << 0);
        wr8(EIC_CTRL, 0x02); // ENABLE
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(EIC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
    }
}

#[inline(always)]
pub fn clear_trx_eic_flag() {
    unsafe { wr32(EIC_INTFLAG, 1 << 0) };
}

#[inline(always)]
pub fn trx_irq_pin_high() -> bool {
    unsafe { (rd32(PORT_IOBUS_BASE + PORT_GROUP_STRIDE + PORT_IN) & (1 << 0)) != 0 }
}

#[inline(always)]
fn spi_delay_cycles(n: u32) {
    for _ in 0..n {
        cortex_m::asm::nop();
    }
}

#[inline(always)]
pub fn spi_cs_low() {
    unsafe { wr32(PORT_IOBUS_BASE + PORT_GROUP_STRIDE + PORT_OUTCLR, 1 << 31) };
    // AT86RF233 t1 (SEL low -> first SCK rising) >= 180 ns (>= 9 cycles at 48 MHz)
    spi_delay_cycles(10);
}

#[inline(always)]
pub fn spi_cs_high() {
    // Ensure last SPI shift clock has fully completed (INTFLAG.TXC = bit 1) before raising SEL (t8 >= 80 ns)
    unsafe { while (rd8(S4_INTFLAG) & 0x02) == 0 {} }
    spi_delay_cycles(5);
    unsafe { wr32(PORT_IOBUS_BASE + PORT_GROUP_STRIDE + PORT_OUTSET, 1 << 31) };
    // AT86RF233 t9 (SEL high pulse width between transactions) >= 250 ns (>= 12 cycles at 48 MHz)
    spi_delay_cycles(14);
}

#[inline(always)]
pub fn trx_set_rstn(low_reset: bool) {
    unsafe {
        let port_b = PORT_IOBUS_BASE + PORT_GROUP_STRIDE;
        if low_reset {
            wr32(port_b + PORT_OUTCLR, 1 << 15);
        } else {
            wr32(port_b + PORT_OUTSET, 1 << 15);
        }
    }
}

#[inline(always)]
pub fn trx_set_slp_tr(high: bool) {
    unsafe {
        if high {
            wr32(PORT_IOBUS_BASE + PORT_OUTSET, 1 << 20);
        } else {
            wr32(PORT_IOBUS_BASE + PORT_OUTCLR, 1 << 20);
        }
    }
}

#[inline(always)]
pub fn spi_xfer(byte: u8) -> u8 {
    unsafe {
        while (rd8(S4_INTFLAG) & 0x01) == 0 {}
        wr32(S4_DATA, byte as u32);
        while (rd8(S4_INTFLAG) & 0x04) == 0 {}
        rd32(S4_DATA) as u8
    }
}

/// Tight inlined SPI bulk read (one byte per RXC; safe across SAMR21 APB/GCLK4 clock domain).
#[inline(always)]
pub fn spi_read_buf(dst: &mut [u8]) {
    unsafe {
        while (rd8(S4_INTFLAG) & 0x01) == 0 {}
        for b in dst.iter_mut() {
            wr32(S4_DATA, 0);
            while (rd8(S4_INTFLAG) & 0x04) == 0 {}
            *b = rd32(S4_DATA) as u8;
        }
    }
}

/// Start the next SPI octet before observing the previous one (software FCS
/// work overlaps the shift). Only for a prefix known to be fully buffered.
#[cfg(feature = "early-rx")]
#[inline(always)]
pub fn spi_read_buf_observe(dst: &mut [u8], mut observe: impl FnMut(u8)) {
    let Some((last, prefix)) = dst.split_last_mut() else {
        return;
    };
    unsafe {
        while rd8(S4_INTFLAG) & 1 == 0 {}
        wr32(S4_DATA, 0);
        for b in prefix {
            while rd8(S4_INTFLAG) & 4 == 0 {}
            let x = rd32(S4_DATA) as u8;
            wr32(S4_DATA, 0); // previous octet completed, so DATA is writable
            *b = x;
            observe(x);
        }
        while rd8(S4_INTFLAG) & 4 == 0 {}
        *last = rd32(S4_DATA) as u8;
        observe(*last);
    }
}

/// IRQ is the Frame Buffer Empty signal during a live FIFO read. Give it at
/// least t12 = 750 ns to settle; do not extend the wait across an ACK deadline.
#[cfg(feature = "early-rx")]
pub fn spi_read_live_octet(deadline: u16) -> Option<u8> {
    // A counted loop of 40 NOPs is not a 40-cycle delay on Thumb-1.
    unsafe {
        core::arch::asm!(
            ".rept 40",
            "nop",
            ".endr",
            options(nomem, nostack, preserves_flags)
        )
    };
    while trx_irq_pin_high() {
        if tc5_ticks16().wrapping_sub(deadline) as i16 >= 0 {
            return None;
        }
    }
    Some(spi_xfer(0))
}

/// Tight inlined SPI bulk write (one byte per RXC; safe across SAMR21 APB/GCLK4 clock domain).
#[inline(always)]
pub fn spi_write_buf(src: &[u8]) {
    unsafe {
        while (rd8(S4_INTFLAG) & 0x01) == 0 {}
        for &b in src {
            wr32(S4_DATA, b as u32);
            while (rd8(S4_INTFLAG) & 0x04) == 0 {}
            let _ = rd32(S4_DATA);
        }
    }
}

/// Initialize TC4 (1 us one-shot down-counter matching `samr21Timer.c`) and TC5 (1 us free-running counter).
pub fn init_radio_timers() {
    unsafe {
        // TC4: 16-bit down-counting one-shot timer, 1 MHz tick -> 1 us resolution, OVF IRQ on zero
        wr16(TC4_BASE + TC_CTRLA, 0x00); // disable
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        wr16(TC4_BASE + TC_CTRLA, 0x01); // SWRST
        for _ in 0..HW_SYNC_LIMIT {
            if (rd16(TC4_BASE + TC_CTRLA) & 0x01) == 0 && (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        wr8(TC4_BASE + TC_INTENCLR, 0xFF);
        wr8(TC4_BASE + TC_INTENSET, 1 << 0); // OVF interrupt (fires when down-counter reaches 0)
                                             // ENABLE | COUNT16 | WAVEGEN=MFRQ | PRESCALER=/1 | RUNSTDBY | PRESCSYNC=GCLK
        wr16(TC4_BASE + TC_CTRLA, (1 << 1) | (0x01 << 5) | (1 << 11));
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        // STOP | DIR (count down) | ONESHOT
        wr8(TC4_BASE + TC_CTRLBSET, (0x02 << 6) | (1 << 0) | (1 << 2));
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        wr8(TC4_BASE + TC_INTFLAG, 0xFF);

        // TC5: 16-bit continuous free-running 1 us counter with OVF IRQ for 64-bit epoch extension
        wr16(TC5_BASE + TC_CTRLA, 0x01); // SWRST
        for _ in 0..HW_SYNC_LIMIT {
            if (rd16(TC5_BASE + TC_CTRLA) & 0x01) == 0 && (rd8(TC5_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        wr8(TC5_BASE + TC_INTENCLR, 0xFF);
        wr8(TC5_BASE + TC_INTFLAG, 0xFF);
        wr8(TC5_BASE + TC_INTENSET, 1 << 0); // OVF interrupt every 65.536 ms
        wr16(TC5_BASE + TC_CTRLA, (1 << 1) | (1 << 11)); // ENABLE | RUNSTDBY (1 MHz)
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC5_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
            service_watchdog();
        }
        // Continuous read-synchronization of TC5 COUNT16 (offset 0x10)
        wr16(TC5_BASE + TC_READREQ, 0x4000 | (TC_COUNT16 as u16));
    }
}

pub fn tc4_start_oneshot_us(delay_us: u16) {
    let ticks = delay_us.max(2);
    unsafe {
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
        }
        wr8(TC4_BASE + TC_INTFLAG, 0xFF);
        wr16(TC4_BASE + TC_COUNT16, ticks);
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
        }
        wr8(TC4_BASE + TC_CTRLBSET, 0x01 << 6); // CMD_RETRIGGER (starts down-count from ticks -> OVF)
    }
}

pub fn tc4_stop() {
    unsafe {
        for _ in 0..HW_SYNC_LIMIT {
            if (rd8(TC4_BASE + TC_STATUS) & 0x80) == 0 {
                break;
            }
        }
        wr8(TC4_BASE + TC_CTRLBSET, 0x02 << 6); // CMD_STOP
        wr8(TC4_BASE + TC_INTFLAG, 0xFF);
    }
}

#[inline(always)]
pub fn tc4_clear_irq() {
    unsafe { wr8(TC4_BASE + TC_INTFLAG, 0xFF) };
}

static TC5_EPOCHS: AtomicU32 = AtomicU32::new(0);

/// TC5 is free-running in NFRQ mode; CC0 raises a match without changing COUNT.
/// Call under the radio lock. The 20 ms deadline is within one 16-bit epoch.
pub fn tc5_arm_compare(deadline_us: u64) -> bool {
    tc5_arm(TC_CC0, TC_MC0, deadline_us)
}

pub fn tc5_cancel_compare() {
    tc5_cancel(TC_MC0);
}

#[cfg(feature = "early-rx")]
pub fn tc5_arm_rx_compare(deadline_us: u64) -> bool {
    tc5_arm(TC_CC0 + 2, TC_MC1, deadline_us)
}

#[cfg(feature = "early-rx")]
pub fn tc5_cancel_rx_compare() {
    tc5_cancel(TC_MC1);
}

fn tc5_arm(cc: usize, mask: u8, deadline_us: u64) -> bool {
    tc5_cancel(mask);
    unsafe {
        if rd8(TC5_BASE + TC_STATUS) & 0x80 != 0 {
            return false;
        }
        wr16(TC5_BASE + cc, deadline_us as u16);
        wr8(TC5_BASE + TC_INTENSET, mask);
        true
    }
}

fn tc5_cancel(mask: u8) {
    unsafe {
        wr8(TC5_BASE + TC_INTENCLR, mask);
        wr8(TC5_BASE + TC_INTFLAG, mask);
    }
}

/// Returns (overflow, enabled TDM match, enabled early-RX match).
pub fn tc5_service_irq() -> (bool, bool, bool) {
    unsafe {
        let flags = rd8(TC5_BASE + TC_INTFLAG);
        let enabled_matches = flags & rd8(TC5_BASE + TC_INTENSET);
        let overflow = flags & TC_OVF != 0;
        let tdm = enabled_matches & TC_MC0 != 0;
        #[cfg(feature = "early-rx")]
        let prefetch = enabled_matches & TC_MC1 != 0;
        #[cfg(not(feature = "early-rx"))]
        let prefetch = false;
        if overflow {
            wr8(TC5_BASE + TC_INTFLAG, TC_OVF);
            TC5_EPOCHS.store(
                TC5_EPOCHS.load(Ordering::Relaxed).wrapping_add(1),
                Ordering::Relaxed,
            );
        }
        if tdm {
            tc5_cancel_compare();
        }
        #[cfg(feature = "early-rx")]
        if prefetch {
            tc5_cancel_rx_compare();
        }
        (overflow, tdm, prefetch)
    }
}

/// Cheap elapsed-time samples for sections shorter than one 65.536 ms epoch.
#[inline(always)]
pub fn tc5_ticks16() -> u16 {
    unsafe { rd16(TC5_BASE + TC_COUNT16) }
}

/// Read the free-running clock without holding off radio IRQs. Retry if the
/// overflow ISR preempted the snapshot; also handle overflow awaiting service.
#[inline]
pub fn tc5_now_us64() -> u64 {
    loop {
        let ep = TC5_EPOCHS.load(Ordering::Relaxed);
        compiler_fence(Ordering::SeqCst);
        let (cnt, pending) = unsafe {
            let cnt = rd16(TC5_BASE + TC_COUNT16);
            if rd8(TC5_BASE + TC_INTFLAG) & 1 != 0 {
                (rd16(TC5_BASE + TC_COUNT16), 1)
            } else {
                (cnt, 0)
            }
        };
        compiler_fence(Ordering::SeqCst);
        if TC5_EPOCHS.load(Ordering::Relaxed) == ep {
            return ((u64::from(ep) + pending) << 16) | u64::from(cnt);
        }
    }
}
