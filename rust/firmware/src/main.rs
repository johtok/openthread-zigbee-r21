#![no_std]
#![no_main]

//! ConBee II: Zigbee coordinator (deCONZ) and Thread RCP (Spinel for host OTBR/Matter).

mod at86rf233;
mod cdc;
mod pac;
#[cfg(feature = "early-rx")]
mod rx_overlap;
mod samr21;
mod scheduler;

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
use cortex_m_rt as _; // Link Reset and default exception handlers.

// Runs before the RAM image is initialized. Do not inherit IRQ or sleep state
// from the bootloader; RTIC enables the application vectors after init returns.
core::arch::global_asm!(
    ".section .text.__pre_init, \"ax\"",
    ".global __pre_init",
    ".thumb_func",
    "__pre_init:",
    "  cpsid i",
    "  ldr r0, =0xE000ED08",
    "  ldr r1, =0x00005000",
    "  str r1, [r0]",
    "  ldr r0, =0xE000E180",
    "  ldr r1, =0xFFFFFFFF",
    "  str r1, [r0]",
    "  ldr r0, =0xE000E280",
    "  str r1, [r0]",
    "  ldr r0, =0xE000E010",
    "  movs r1, #0",
    "  str r1, [r0]",
    "  ldr r0, =0xE000ED10",
    "  str r1, [r0]",
    "  bx lr",
);

#[repr(C)]
pub struct HealthStats {
    eic_irqs: AtomicU32,
    usb_irqs: AtomicU32,
    wfi_sleeps: AtomicU32,
    zlp_sent: AtomicU32,
    stack_free_watermark_bytes: AtomicU32,
}

// Preserve the debugger-visible layout. Each counter has exactly one writer.
#[no_mangle]
pub static HEALTH_STATS: HealthStats = HealthStats {
    eic_irqs: AtomicU32::new(0),
    usb_irqs: AtomicU32::new(0),
    wfi_sleeps: AtomicU32::new(0),
    zlp_sent: AtomicU32::new(0),
    stack_free_watermark_bytes: AtomicU32::new(0),
};

fn increment(counter: &AtomicU32) {
    counter.store(counter.load(Relaxed).wrapping_add(1), Relaxed);
}

const CRASH_MAGIC: u32 = 0xC0B2_DEAD;

#[repr(C)]
#[derive(Clone, Copy)]
struct CrashBreadcrumb {
    magic: u32,
    panic_count: u32,
}

#[link_section = ".uninit"]
static mut CRASH_BREADCRUMB: MaybeUninit<CrashBreadcrumb> = MaybeUninit::uninit();

fn init_or_read_panic_count() -> u32 {
    unsafe {
        let ptr = core::ptr::addr_of_mut!(CRASH_BREADCRUMB).cast::<CrashBreadcrumb>();
        let cur = core::ptr::read_volatile(ptr);
        if cur.magic == CRASH_MAGIC {
            cur.panic_count
        } else {
            core::ptr::write_volatile(
                ptr,
                CrashBreadcrumb {
                    magic: CRASH_MAGIC,
                    panic_count: 0,
                },
            );
            0
        }
    }
}

#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    cortex_m::interrupt::disable();
    unsafe {
        let ptr = core::ptr::addr_of_mut!(CRASH_BREADCRUMB).cast::<CrashBreadcrumb>();
        let cur = core::ptr::read_volatile(ptr);
        let panic_count = if cur.magic == CRASH_MAGIC {
            cur.panic_count.saturating_add(1)
        } else {
            1
        };
        core::ptr::write_volatile(
            ptr,
            CrashBreadcrumb {
                magic: CRASH_MAGIC,
                panic_count,
            },
        );
    }
    cortex_m::peripheral::SCB::sys_reset()
}

fn pack_diag_snapshot(out: &mut [u8; 48], panic_count: u32, stats: dual_radio::RadioStats) {
    let vals = [
        HEALTH_STATS.eic_irqs.load(Relaxed),
        HEALTH_STATS.usb_irqs.load(Relaxed),
        HEALTH_STATS.wfi_sleeps.load(Relaxed),
        HEALTH_STATS.zlp_sent.load(Relaxed),
        HEALTH_STATS.stack_free_watermark_bytes.load(Relaxed),
        panic_count,
        stats.rx_zigbee,
        stats.rx_thread,
        stats.ack_imm_sent,
        stats.ack_enh_sent,
        stats.tx_zigbee,
        stats.tx_thread,
    ];
    for (dst, val) in out.chunks_exact_mut(4).zip(vals) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

const STACK_CANARY_WORD: u32 = 0xA5A5_A5A5;

extern "C" {
    static mut __euninit: u32;
}

// Leave the warm-reset panic breadcrumb in .uninit untouched.

#[inline(never)]
unsafe fn paint_stack_canary() {
    let mut p = (core::ptr::addr_of_mut!(__euninit) as usize + 3) & !3;
    let end = cortex_m::register::msp::read().saturating_sub(256) as usize & !3;
    while p < end {
        core::ptr::write_volatile(p as *mut u32, STACK_CANARY_WORD);
        p += 4;
    }
}

#[inline(never)]
unsafe fn measure_stack_free_bytes() -> u32 {
    let start = (core::ptr::addr_of_mut!(__euninit) as usize + 3) & !3;
    let end = cortex_m::register::msp::read().saturating_sub(64) as usize & !3;
    let mut p = start;
    while p < end && core::ptr::read_volatile(p as *const u32) == STACK_CANARY_WORD {
        p += 4;
    }
    p.saturating_sub(start) as u32
}
