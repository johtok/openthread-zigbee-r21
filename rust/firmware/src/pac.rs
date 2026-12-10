//! Minimal register-exact SAMR21E18A PAC + Cortex-M0+ vector table for RTIC v2.

#![allow(dead_code, non_camel_case_types)]

pub use cortex_m::interrupt::InterruptNumber;

pub const NVIC_PRIO_BITS: u8 = 2;

/// SAMR21E18A peripheral interrupt numbers (verified against CMSIS `samr21e18a.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Interrupt {
    PM = 0,
    SYSCTRL = 1,
    WDT = 2,
    RTC = 3,
    EIC = 4,
    NVMCTRL = 5,
    DMAC = 6,
    USB = 7,
    EVSYS = 8,
    SERCOM0 = 9,
    SERCOM1 = 10,
    SERCOM2 = 11,
    SERCOM3 = 12,
    SERCOM4 = 13,
    SERCOM5 = 14,
    TCC0 = 15,
    TCC1 = 16,
    TCC2 = 17,
    TC3 = 18,
    TC4 = 19,
    TC5 = 20,
    ADC = 23,
    AC = 24,
    PTC = 26,
}

unsafe impl InterruptNumber for Interrupt {
    #[inline(always)]
    fn number(self) -> u16 {
        self as u16
    }
}

// svd2rust-compatible value namespace used by the RTIC app macro.
pub use Interrupt as interrupt;

#[derive(Copy, Clone)]
pub union Vector {
    _handler: unsafe extern "C" fn(),
    _reserved: u32,
}

extern "C" {
    fn PM();
    fn SYSCTRL();
    fn WDT();
    fn RTC();
    fn EIC();
    fn NVMCTRL();
    fn DMAC();
    fn USB();
    fn EVSYS();
    fn SERCOM0();
    fn SERCOM1();
    fn SERCOM2();
    fn SERCOM3();
    fn SERCOM4();
    fn SERCOM5();
    fn TCC0();
    fn TCC1();
    fn TCC2();
    fn TC3();
    fn TC4();
    fn TC5();
    fn ADC();
    fn AC();
    fn PTC();
}

#[link_section = ".vector_table.interrupts"]
#[no_mangle]
pub static __INTERRUPTS: [Vector; 28] = [
    Vector { _handler: PM },
    Vector { _handler: SYSCTRL },
    Vector { _handler: WDT },
    Vector { _handler: RTC },
    Vector { _handler: EIC },
    Vector { _handler: NVMCTRL },
    Vector { _handler: DMAC },
    Vector { _handler: USB },
    Vector { _handler: EVSYS },
    Vector { _handler: SERCOM0 },
    Vector { _handler: SERCOM1 },
    Vector { _handler: SERCOM2 },
    Vector { _handler: SERCOM3 },
    Vector { _handler: SERCOM4 },
    Vector { _handler: SERCOM5 },
    Vector { _handler: TCC0 },
    Vector { _handler: TCC1 },
    Vector { _handler: TCC2 },
    Vector { _handler: TC3 },
    Vector { _handler: TC4 },
    Vector { _handler: TC5 },
    Vector { _reserved: 0 },
    Vector { _reserved: 0 },
    Vector { _handler: ADC },
    Vector { _handler: AC },
    Vector { _reserved: 0 },
    Vector { _handler: PTC },
    Vector { _reserved: 0 },
];

/// Minimal peripheral handle passed to RTIC `init`.
pub struct Peripherals {
    _private: (),
}

impl Peripherals {
    #[inline]
    pub unsafe fn steal() -> Self {
        Self { _private: () }
    }
}

// --- Peripheral Base Addresses (CMSIS samr21e18a.h) ---
pub const PM_BASE: usize = 0x4000_0400;
pub const SYSCTRL_BASE: usize = 0x4000_0800;
pub const GCLK_BASE: usize = 0x4000_0C00;
pub const WDT_BASE: usize = 0x4000_1000;
pub const RTC_BASE: usize = 0x4000_1400;
pub const EIC_BASE: usize = 0x4000_1800;
pub const DSU_BASE: usize = 0x4100_2000;
pub const NVMCTRL_BASE: usize = 0x4100_4000;
pub const PORT_BASE: usize = 0x4100_4400;
pub const DMAC_BASE: usize = 0x4100_4800;
pub const USB_BASE: usize = 0x4100_5000;
pub const SERCOM4_BASE: usize = 0x4200_1800;
pub const TC3_BASE: usize = 0x4200_2C00;
pub const TC4_BASE: usize = 0x4200_3000;
pub const TC5_BASE: usize = 0x4200_3400;
pub const RFCTRL_BASE: usize = 0x4200_5400;
pub const PORT_IOBUS_BASE: usize = 0x6000_0000;

// Factory calibration & ConBee II User Row addresses
pub const NVMCTRL_USER_BASE: usize = 0x0080_4000;
pub const CONBEE2_IEEE_ADDR: usize = 0x0080_400A; // 8 bytes EUI-64
pub const CONBEE2_USB_SERIAL_ADDR: usize = 0x0080_4012; // 9 ASCII chars
pub const NVMCTRL_OTP4_WORD1: usize = 0x0080_6024; // DFLL COARSE + USB PADCAL fuses
pub const CONBEE2_BOOT_FLAG_ADDR: usize = 0x0000_4FFF;
pub const CONBEE2_NVMEM_BASE: usize = 0x0003_EF00;

// MMIO helpers
#[inline(always)]
pub unsafe fn rd8(addr: usize) -> u8 {
    core::ptr::read_volatile(addr as *const u8)
}

#[inline(always)]
pub unsafe fn wr8(addr: usize, val: u8) {
    core::ptr::write_volatile(addr as *mut u8, val);
}

#[inline(always)]
pub unsafe fn rd16(addr: usize) -> u16 {
    core::ptr::read_volatile(addr as *const u16)
}

#[inline(always)]
pub unsafe fn wr16(addr: usize, val: u16) {
    core::ptr::write_volatile(addr as *mut u16, val);
}

#[inline(always)]
pub unsafe fn rd32(addr: usize) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

#[inline(always)]
pub unsafe fn wr32(addr: usize, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}
