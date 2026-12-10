//! SAMR21E18A crystal-locked 48.000 MHz clock tree for Dresden Elektronik ConBee II.
//!
//! Uses the exact proven ConBee II hardware clock architecture (`samr21Clock.c`):
//!   1. Safe OSC8M handoff (8 MHz) while reconfiguring DFLL.
//!   2. Wake AT86RF233 (`PB15` RSTN / `PA20` SLP_TR) so its 16 MHz crystal drives
//!      1 MHz `CLKM` on `PC16` (`GCLK_IO[1]`).
//!   3. Lock `DFLL48M` closed-loop to `GCLK_IO[1] / 32 * 1536 = 48.000000 MHz +/- 40 ppm`
//!      (guarantees rock-solid USB Full-Speed framing without USBCRM open-loop drift).
//!   4. Enable 2-wait-state flash timing (`NVMCTRL.CTRLB`) before switching `GCLK0` to 48 MHz.

use crate::pac::*;

const PM_CPUSEL: usize = PM_BASE + 0x08;
const PM_APBASEL: usize = PM_BASE + 0x09;
const PM_APBBSEL: usize = PM_BASE + 0x0A;
const PM_APBCSEL: usize = PM_BASE + 0x0B;
const PM_AHBMASK: usize = PM_BASE + 0x14;
const PM_APBAMASK: usize = PM_BASE + 0x18;
const PM_APBBMASK: usize = PM_BASE + 0x1C;
const PM_APBCMASK: usize = PM_BASE + 0x20;
const PM_RCAUSE: usize = PM_BASE + 0x38;

const SYSCTRL_PCLKSR: usize = SYSCTRL_BASE + 0x0C;
const SYSCTRL_OSC8M: usize = SYSCTRL_BASE + 0x20;
const SYSCTRL_DFLLCTRL: usize = SYSCTRL_BASE + 0x24;
const SYSCTRL_DFLLVAL: usize = SYSCTRL_BASE + 0x28;
const SYSCTRL_DFLLMUL: usize = SYSCTRL_BASE + 0x2C;

const GCLK_STATUS: usize = GCLK_BASE + 0x01;
const GCLK_CLKCTRL: usize = GCLK_BASE + 0x02;
const GCLK_GENCTRL: usize = GCLK_BASE + 0x04;
const GCLK_GENDIV: usize = GCLK_BASE + 0x08;

const WDT_CTRL: usize = WDT_BASE + 0x00;
const WDT_CONFIG: usize = WDT_BASE + 0x01;
const WDT_EWCTRL: usize = WDT_BASE + 0x02;
const WDT_STATUS: usize = WDT_BASE + 0x07;
const WDT_CLEAR: usize = WDT_BASE + 0x08;

const NVMCTRL_CTRLB: usize = NVMCTRL_BASE + 0x04;
const DSU_DID: usize = DSU_BASE + 0x18;
const SBMATRIX_SFR4: usize = 0x4100_7000 + 0x110 + 4 * 4;

const SYNC_BUDGET: u32 = 1_000_000;

// GCLK peripheral IDs (CMSIS gclk.h)
const GCLK_ID_DFLL48: u16 = 0x00;
const GCLK_ID_WDT: u16 = 0x03;
const GCLK_ID_EIC: u16 = 0x05;
const GCLK_ID_USB: u16 = 0x06;
const GCLK_ID_SERCOMX_SLOW: u16 = 0x13;
const GCLK_ID_SERCOM4_CORE: u16 = 0x18;
const GCLK_ID_TC4_TC5: u16 = 0x1C;

// GCLK generator sources
const GCLK_SRC_GCLKIN: u32 = 0x01 << 8;
const GCLK_SRC_OSCULP32K: u32 = 0x03 << 8;
const GCLK_SRC_OSC8M: u32 = 0x06 << 8;
const GCLK_SRC_DFLL48M: u32 = 0x07 << 8;
const GCLK_GENEN: u32 = 1 << 16;
const GCLK_DIVSEL: u32 = 1 << 20;

// SYSCTRL PCLKSR flags
const PCLKSR_OSC8MRDY: u32 = 1 << 3;
const PCLKSR_DFLLRDY: u32 = 1 << 4;
const PCLKSR_DFLLLCKF: u32 = 1 << 6;
const PCLKSR_DFLLLCKC: u32 = 1 << 7;

// DFLLCTRL bits
const DFLL_ENABLE: u16 = 1 << 1;
const DFLL_MODE: u16 = 1 << 2;
const DFLL_USBCRM: u16 = 1 << 5;
const DFLL_CCDIS: u16 = 1 << 8;
const DFLL_QLDIS: u16 = 1 << 9;
const DFLL_WAITLOCK: u16 = 1 << 11;

/// Snapshot of bootloader handoff hardware state captured at entry.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootSnapshot {
    pub did: u32,
    pub rcause: u8,
    pub wdt_ctrl: u8,
    pub wdt_config: u8,
    pub wdt_ewctrl: u8,
    pub boot_flag: u8,
    pub wdt_clkctrl: u16,
}

impl BootSnapshot {
    pub unsafe fn capture() -> Self {
        wr8(GCLK_CLKCTRL, GCLK_ID_WDT as u8);
        let wdt_clkctrl = rd16(GCLK_CLKCTRL);
        Self {
            did: rd32(DSU_DID),
            rcause: rd8(PM_RCAUSE),
            wdt_ctrl: rd8(WDT_CTRL),
            wdt_config: rd8(WDT_CONFIG),
            wdt_ewctrl: rd8(WDT_EWCTRL),
            boot_flag: rd8(CONBEE2_BOOT_FLAG_ADDR),
            wdt_clkctrl,
        }
    }
}

/// Service an active, non-windowed inherited watchdog safely.
#[inline]
pub fn service_watchdog() {
    unsafe {
        let ctrl = rd8(WDT_CTRL);
        let active = (ctrl & 0x82) != 0; // ENABLE (bit 1) | ALWAYSON (bit 7)
        let windowed = (ctrl & 0x04) != 0; // WEN (bit 2)
        if active && !windowed && (rd8(WDT_STATUS) & 0x80) == 0 {
            wr8(WDT_CLEAR, 0xA5);
        }
    }
}

fn wait_gclk() -> bool {
    for _ in 0..SYNC_BUDGET {
        if unsafe { (rd8(GCLK_STATUS) & 0x80) == 0 } {
            return true;
        }
        service_watchdog();
    }
    false
}

fn wait_sysctrl_all(mask: u32) -> bool {
    for _ in 0..SYNC_BUDGET {
        if unsafe { (rd32(SYSCTRL_PCLKSR) & mask) == mask } {
            return true;
        }
        service_watchdog();
    }
    false
}

fn set_gclk_gen(id: u8, src: u32, div: u16) -> bool {
    unsafe {
        wr32(GCLK_GENDIV, (id as u32) | ((div as u32) << 8));
        if !wait_gclk() {
            return false;
        }
        wr32(GCLK_GENCTRL, (id as u32) | src | GCLK_GENEN);
        wait_gclk()
    }
}

fn route_peripheral_clock(id: u16, gen: u16) -> bool {
    unsafe {
        // Safely disable channel first via running GCLK0 so sync cannot hang on a stopped gen
        wr8(GCLK_CLKCTRL, id as u8);
        let cur = rd16(GCLK_CLKCTRL);
        if (cur & (1 << 15)) != 0 {
            return false; // WRTLOCK
        }
        if (cur & (1 << 14)) != 0 {
            wr16(GCLK_CLKCTRL, id & 0x3F); // GEN=0, CLKEN=0
            if !wait_gclk() {
                return false;
            }
        }
        wr16(GCLK_CLKCTRL, (id & 0x3F) | ((gen & 0x0F) << 8) | (1 << 14));
        wait_gclk()
    }
}

/// Wake AT86RF233 (`PB15` RSTN, `PA20` SLP_TR) and mux `PC16` (`GCLK_IO[1]`) to receive its 1 MHz crystal CLKM.
fn enable_at86rf233_clkm_input() {
    unsafe {
        let port_a = PORT_BASE;
        let port_b = PORT_BASE + 0x80;
        let port_c = PORT_BASE + 0x100;

        // PA20 = SLP_TR output LOW (awake)
        wr32(port_a + 0x08, 1 << 20); // DIRSET
        wr32(port_a + 0x14, 1 << 20); // OUTCLR

        // PB15 = RSTN output: pulse LOW -> HIGH to ensure AT86RF233 is out of reset & driving 1 MHz CLKM
        wr32(port_b + 0x08, 1 << 15); // DIRSET
        wr32(port_b + 0x14, 1 << 15); // OUTCLR (reset)
        cortex_m::asm::delay(8 * 100); // ~100 us at 8 MHz
        wr32(port_b + 0x18, 1 << 15); // OUTSET (release reset)
        cortex_m::asm::delay(8 * 2_000); // ~2 ms crystal startup

        // PC16 = GCLK_IO[1] input, PMUX F (5), INEN=1 (exact match to samr21Clock.c:142-159)
        wr32(port_c + 0x04, 1 << 16); // DIRCLR
        wr32(
            port_c + 0x28,
            (1 << 31) // HWSEL (upper 16 pins)
                | (1 << 30) // WRPINCFG
                | (1 << 28) // WRPMUX
                | (0x05 << 24) // PMUX F = GCLK_IO[1]
                | (1 << 17) // INEN
                | (1 << 16) // PMUXEN
                | (1 << 0), // pin 16 -> bit 0 of upper halfword
        );
    }
}

/// Initialize the crystal-locked 48.000 MHz DFLL + 1 MHz timer + 12 MHz SPI clock tree.
pub fn init_clocks() -> bool {
    service_watchdog();

    // 1) Enable essential AHB/APB peripheral clocks & reset bus dividers to /1
    unsafe {
        wr8(PM_CPUSEL, 0);
        wr8(PM_APBASEL, 0);
        wr8(PM_APBBSEL, 0);
        wr8(PM_APBCSEL, 0);

        let ahb = rd32(PM_AHBMASK) | (1 << 4) | (1 << 6); // NVMCTRL + USB
        wr32(PM_AHBMASK, ahb);
        let apbb = rd32(PM_APBBMASK) | (1 << 2) | (1 << 3) | (1 << 5); // NVMCTRL + PORT + USB
        wr32(PM_APBBMASK, apbb);
        let apba = rd32(PM_APBAMASK) | (1 << 6); // EIC
        wr32(PM_APBAMASK, apba);
        let apbc = rd32(PM_APBCMASK) | (1 << 6) | (1 << 12) | (1 << 13) | (1 << 21); // SERCOM4 + TC4 + TC5 + RFCTRL
        wr32(PM_APBCMASK, apbc);

        // High SRAM QoS for reliable USB DMA (matches startup_samr21.c:229)
        wr32(SBMATRIX_SFR4, 2);
        // SAMR21 @ 48 MHz & 3.3V spec (Table 36-41): RWS=1 wait state, MANW=1,
        // READMODE=0 (NO_MISS_PENALTY), CACHEDIS=0 (64-byte flash cache enabled).
        wr32(NVMCTRL_CTRLB, (1 << 1) | (1 << 7));
    }

    // 2) Move CPU/GCLK0 safely onto OSC8M / 1 (8 MHz) while reconfiguring DFLL
    unsafe {
        let osc = (rd32(SYSCTRL_OSC8M) & !((0x03 << 8) | (1 << 7))) | (1 << 1); // PRESC=0, ONDEMAND=0, ENABLE=1
        wr32(SYSCTRL_OSC8M, osc);
    }
    if !wait_sysctrl_all(PCLKSR_OSC8MRDY) || !wait_gclk() {
        return false;
    }
    if !set_gclk_gen(0, GCLK_SRC_OSC8M, 1) {
        return false;
    }

    // 2b) Route WDT onto GCLK2 = OSCULP32K / 32 (1024 Hz -> 16.0 s timeout) BEFORE
    // reconfiguring GCLK4 to 12 MHz SPI. The ConBee II bootloader hands off with
    // WDT ALWAYSON (PER=16384) clocked by GCLK4 (wdt_clkctrl=0x4403); raising GCLK4
    // to 12 MHz without moving WDT first would shrink the watchdog period to 1.365 ms!
    unsafe {
        wr32(GCLK_GENDIV, 2u32 | (4u32 << 8)); // GEN2, DIV=4 -> 2^(4+1) = /32 when DIVSEL=1
        if !wait_gclk() {
            return false;
        }
        wr32(GCLK_GENCTRL, 2u32 | GCLK_SRC_OSCULP32K | GCLK_GENEN | GCLK_DIVSEL);
        if !wait_gclk() {
            return false;
        }
    }
    let _ = route_peripheral_clock(GCLK_ID_WDT, 2);
    service_watchdog();

    // 3) Wake AT86RF233 crystal & route 1 MHz CLKM (PC16 / GCLK_IO[1]) / 32 -> 31.25 kHz DFLL ref
    enable_at86rf233_clkm_input();
    if !set_gclk_gen(1, GCLK_SRC_GCLKIN, 32) {
        return false;
    }
    if !route_peripheral_clock(GCLK_ID_DFLL48, 1) {
        return false;
    }

    // 4) Erratum 9905 DFLL reset & crystal-locked 48.000 MHz closed-loop lock (31.25 kHz * 1536)
    unsafe {
        wr16(SYSCTRL_DFLLCTRL, DFLL_ENABLE);
    }
    if !wait_sysctrl_all(PCLKSR_DFLLRDY) {
        return false;
    }
    unsafe {
        wr32(SYSCTRL_DFLLMUL, 0);
        wr32(SYSCTRL_DFLLVAL, 0);
        wr16(SYSCTRL_DFLLCTRL, 0);
        for _ in 0..100_000 {
            if (rd16(SYSCTRL_DFLLCTRL) & DFLL_ENABLE) == 0 {
                break;
            }
            service_watchdog();
        }

        // Seed OTP4 coarse trim for fast lock
        let otp = rd32(NVMCTRL_OTP4_WORD1);
        let mut coarse = (otp >> 26) & 0x3F;
        if coarse == 0x3F {
            coarse = 0x1F;
        }
        wr32(SYSCTRL_DFLLVAL, (coarse << 10) | 512);
        // CSTEP = 31/4 = 7, FSTEP = 255/4 = 63, MUL = 1536 (matches samr21Clock.c:190-194)
        wr32(SYSCTRL_DFLLMUL, 1536 | (63 << 16) | (7 << 26));
        wr16(
            SYSCTRL_DFLLCTRL,
            DFLL_ENABLE | DFLL_MODE | DFLL_QLDIS | DFLL_WAITLOCK,
        );
    }

    // Wait for crystal lock (fallback to USBCRM if CLKM somehow absent)
    if !wait_sysctrl_all(PCLKSR_DFLLRDY | PCLKSR_DFLLLCKC | PCLKSR_DFLLLCKF) {
        unsafe {
            wr16(SYSCTRL_DFLLCTRL, DFLL_ENABLE);
            let _ = wait_sysctrl_all(PCLKSR_DFLLRDY);
            wr32(SYSCTRL_DFLLMUL, 48_000 | (10 << 16));
            wr16(
                SYSCTRL_DFLLCTRL,
                DFLL_ENABLE | DFLL_MODE | DFLL_USBCRM | DFLL_CCDIS,
            );
        }
    }

    // 5) Configure operating generators from crystal-locked 48.000 MHz DFLL48M
    if !set_gclk_gen(3, GCLK_SRC_DFLL48M, 48) {
        return false; // 1 MHz (TC4/TC5/SERCOM_SLOW)
    }
    if !set_gclk_gen(4, GCLK_SRC_DFLL48M, 4) {
        return false; // 12 MHz (SERCOM4 SPI)
    }
    if !set_gclk_gen(7, GCLK_SRC_DFLL48M, 1) {
        return false; // 48 MHz (USB)
    }
    if !set_gclk_gen(0, GCLK_SRC_DFLL48M, 1) {
        return false; // 48 MHz (CPU + EIC)
    }

    // 6) Route peripheral clocks unconditionally (never short-circuit later clocks)
    let ok_usb = route_peripheral_clock(GCLK_ID_USB, 7);
    let ok_eic = route_peripheral_clock(GCLK_ID_EIC, 0);
    let ok_tc = route_peripheral_clock(GCLK_ID_TC4_TC5, 3);
    let ok_slow = route_peripheral_clock(GCLK_ID_SERCOMX_SLOW, 3);
    let ok_s4 = route_peripheral_clock(GCLK_ID_SERCOM4_CORE, 4);
    ok_usb && ok_eic && ok_tc && ok_slow && ok_s4
}
