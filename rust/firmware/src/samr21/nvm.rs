//! ConBee II User Row reader (factory EUI-64 & USB serial) and strictly bounded
//! wear-leveled NVM storage inside `0x0003EF00..0x0003FCFF` (14 x 256-byte rows).
//!
//! Safety invariant: NEVER writes to bootloader (`0x0000..0x4FFF`), boot flag (`0x4FFF`),
//! or preserved stock Zigbee PDS (`0x5100..0x90FF`).

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::pac::*;
use crate::samr21::clocks::service_watchdog;
use crate::samr21::spi_rf::tc5_ticks16;

pub static NV_IRQ_OFF_MAX_US: AtomicU32 = AtomicU32::new(0);
use zigbee_ncp::nv::{NvState, NV_NUM_SLOTS, NV_ROW_SIZE};

const NVMCTRL_CTRLA: usize = NVMCTRL_BASE + 0x00;
const NVMCTRL_INTFLAG: usize = NVMCTRL_BASE + 0x14;
const NVMCTRL_STATUS: usize = NVMCTRL_BASE + 0x18;
const NVMCTRL_ADDR: usize = NVMCTRL_BASE + 0x1C;

const CMD_ER: u16 = 0xA502; // Erase Row
const CMD_WP: u16 = 0xA504; // Write Page
const CMD_PBC: u16 = 0xA544; // Page Buffer Clear

const PAGE_SIZE: usize = 64;
const PAGES_PER_ROW: usize = 4;

/// Read ConBee II factory 8-byte IEEE EUI-64 from User Row `0x0080400A`.
pub fn read_factory_eui64_le() -> [u8; 8] {
    let mut eui = [0u8; 8];
    for (i, b) in eui.iter_mut().enumerate() {
        *b = unsafe { rd8(CONBEE2_IEEE_ADDR + i) };
    }
    // Fallback if unprogrammed (all 0xFF or all 0x00)
    if eui == [0xFF; 8] || eui == [0x00; 8] {
        eui = [0x01, 0x00, 0x00, 0x00, 0x01, 0x2E, 0x21, 0x00];
    }
    eui
}

/// Read ConBee II factory 9-character ASCII USB serial from User Row `0x00804012`.
pub fn read_factory_usb_serial() -> [u8; 9] {
    let mut ser = [0u8; 9];
    let mut valid = true;
    for (i, b) in ser.iter_mut().enumerate() {
        let c = unsafe { rd8(CONBEE2_USB_SERIAL_ADDR + i) };
        if !(0x21..=0x7E).contains(&c) {
            valid = false;
        }
        *b = c;
    }
    if valid {
        ser
    } else {
        *b"DE0000001"
    }
}

/// Load the newest valid Zigbee `NvState` from `0x0003EF00..0x0003FCFF`.
#[inline(never)]
pub fn load_nv_state() -> Option<(NvState, usize)> {
    let mut best: Option<(NvState, usize)> = None;
    for slot in 0..NV_NUM_SLOTS {
        service_watchdog();
        let mut row = [0u8; NV_ROW_SIZE];
        let base = CONBEE2_NVMEM_BASE + slot * NV_ROW_SIZE;
        for (i, b) in row.iter_mut().enumerate() {
            *b = unsafe { rd8(base + i) };
        }
        if let Some(st) = NvState::decode(&row) {
            match best {
                None => best = Some((st, slot)),
                Some((prev, _)) if st.generation > prev.generation => best = Some((st, slot)),
                _ => {}
            }
        }
    }
    best
}

#[inline]
unsafe fn exec_nvm_cmd(cmd: u16) -> bool {
    for _ in 0..100_000 {
        if (rd8(NVMCTRL_INTFLAG) & 0x01) != 0 {
            break;
        }
        service_watchdog();
    }
    wr16(NVMCTRL_STATUS, 0x001E); // clear PROGE/LOCKE/NVME/LOAD
    wr16(NVMCTRL_CTRLA, cmd);
    for _ in 0..200_000 {
        if (rd8(NVMCTRL_INTFLAG) & 0x01) != 0 {
            return (rd16(NVMCTRL_STATUS) & 0x001C) == 0;
        }
        service_watchdog();
    }
    false
}

/// Persist `NvState` to the next wear-leveled slot inside `0x0003EF00..0x0003FCFF`.
/// Returns the slot index written, or `None` if bounds check fails.
#[inline(never)]
pub fn save_nv_state(state: &NvState, slot: usize) -> Option<usize> {
    if slot >= NV_NUM_SLOTS {
        return None;
    }
    let row_addr = CONBEE2_NVMEM_BASE + slot * NV_ROW_SIZE;
    // Hard safety fence: strictly within nvmem [0x3EF00, 0x3FD00)
    if !(CONBEE2_NVMEM_BASE..0x0003_FD00).contains(&row_addr) {
        return None;
    }

    let mut row = [0xFFu8; NV_ROW_SIZE];
    state.encode(&mut row);

    let ok = cortex_m::interrupt::free(|_| {
        let start = tc5_ticks16();
        let result = unsafe { program_nv_row(row_addr, &row) };
        let elapsed = u32::from(tc5_ticks16().wrapping_sub(start));
        NV_IRQ_OFF_MAX_US.store(elapsed.max(NV_IRQ_OFF_MAX_US.load(Relaxed)), Relaxed);
        result
    });
    ok.then_some(slot)
}

/// Elapsed time in the caller is measured modulo the hardware timer's 65.536 ms epoch.
unsafe fn program_nv_row(row_addr: usize, row: &[u8; NV_ROW_SIZE]) -> bool {
    service_watchdog();
    // Erase target 256-byte row (NVMCTRL ADDR is 16-bit halfword address)
    wr32(NVMCTRL_ADDR, (row_addr >> 1) as u32);
    if !exec_nvm_cmd(CMD_ER) {
        return false;
    }

    // Write 4 pages of 64 bytes each (matching samr21Nvm.c)
    for page in 0..PAGES_PER_ROW {
        if !exec_nvm_cmd(CMD_PBC) {
            return false;
        }
        let page_base = row_addr + page * PAGE_SIZE;
        for w in 0..(PAGE_SIZE / 4) {
            let off = page * PAGE_SIZE + w * 4;
            let word = u32::from_le_bytes([row[off], row[off + 1], row[off + 2], row[off + 3]]);
            wr32(page_base + w * 4, word);
        }
        wr32(NVMCTRL_ADDR, (page_base >> 1) as u32);
        if !exec_nvm_cmd(CMD_WP) {
            return false;
        }
    }
    service_watchdog();
    true
}
