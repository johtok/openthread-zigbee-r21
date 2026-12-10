//! Register-exact bare-metal SAMR21E18A USB Device Bus implementing `usb_device::bus::UsbBus`.
//! Supports 8 hardware endpoints (EP0 + 2x CDC ACM: EP1/EP2 Zigbee, EP3/EP4 Thread).

use core::cell::UnsafeCell;
use core::sync::atomic::{compiler_fence, Ordering};
use usb_device::bus::{PollResult, UsbBus};
use usb_device::endpoint::{EndpointAddress, EndpointType};
use usb_device::{Result as UsbResult, UsbDirection, UsbError};

use crate::pac::*;
use crate::samr21::clocks::service_watchdog;

const NUM_ENDPOINTS: usize = 8;
const MAX_PKT_SIZE: usize = 64;

// USB Device Register Offsets (verified against CMSIS usb.h)
const USB_CTRLA: usize = USB_BASE + 0x000;
const USB_SYNCBUSY: usize = USB_BASE + 0x002;
const USB_QOSCTRL: usize = USB_BASE + 0x003;
const USB_CTRLB: usize = USB_BASE + 0x008;
const USB_DADD: usize = USB_BASE + 0x00A;
const USB_INTENCLR: usize = USB_BASE + 0x014;
const USB_INTENSET: usize = USB_BASE + 0x018;
const USB_INTFLAG: usize = USB_BASE + 0x01C;
const USB_EPINTSMRY: usize = USB_BASE + 0x020;
const USB_DESCADD: usize = USB_BASE + 0x024;
const USB_PADCAL: usize = USB_BASE + 0x028;

const USB_EP_BASE: usize = USB_BASE + 0x100;
const USB_EP_STRIDE: usize = 0x20;

#[inline(always)]
const fn ep_cfg(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x00 }
#[inline(always)]
const fn ep_statusclr(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x04 }
#[inline(always)]
const fn ep_statusset(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x05 }
#[inline(always)]
const fn ep_status(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x06 }
#[inline(always)]
const fn ep_intflag(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x07 }
#[inline(always)]
const fn ep_intenclr(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x08 }
#[inline(always)]
const fn ep_intenset(ep: usize) -> usize { USB_EP_BASE + ep * USB_EP_STRIDE + 0x09 }

// INTFLAG bits
const INTFLAG_SUSPEND: u16 = 1 << 0;
const INTFLAG_EORST: u16 = 1 << 3;
const INTFLAG_WAKEUP: u16 = 1 << 4;

// EPINTFLAG bits
const EPINT_TRCPT0: u8 = 1 << 0;
const EPINT_TRCPT1: u8 = 1 << 1;
const EPINT_RXSTP: u8 = 1 << 4;

// EPSTATUS bits
const EPSTAT_DTGLOUT: u8 = 1 << 0;
const EPSTAT_DTGLIN: u8 = 1 << 1;
const EPSTAT_STALLRQ0: u8 = 1 << 4;
const EPSTAT_STALLRQ1: u8 = 1 << 5;
const EPSTAT_BK0RDY: u8 = 1 << 6;
const EPSTAT_BK1RDY: u8 = 1 << 7;

// PORTA offsets for PA24 (DM) / PA25 (DP) PMUX G (0x06)
const PORTA_DIRSET: usize = PORT_BASE + 0x08;
const PORTA_OUTCLR: usize = PORT_BASE + 0x14;
const PORTA_WRCONFIG: usize = PORT_BASE + 0x28;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct UsbDescBank {
    addr: u32,
    pcksize: u32,
    extreg: u16,
    status_bk: u8,
    _reserved: [u8; 5],
}

impl UsbDescBank {
    const fn zero() -> Self {
        Self {
            addr: 0,
            pcksize: 0,
            extreg: 0,
            status_bk: 0,
            _reserved: [0; 5],
        }
    }
}

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct UsbEndpointDesc {
    bank0_out: UsbDescBank,
    bank1_in: UsbDescBank,
}

impl UsbEndpointDesc {
    const fn zero() -> Self {
        Self {
            bank0_out: UsbDescBank::zero(),
            bank1_in: UsbDescBank::zero(),
        }
    }
}

#[repr(C, align(4))]
struct AlignedBuf([u8; MAX_PKT_SIZE]);

impl AlignedBuf {
    const fn zero() -> Self {
        Self([0u8; MAX_PKT_SIZE])
    }
}

struct UsbBuffers {
    descs: [UsbEndpointDesc; NUM_ENDPOINTS],
    out_bufs: [AlignedBuf; NUM_ENDPOINTS],
    in_bufs: [AlignedBuf; NUM_ENDPOINTS],
}

struct SyncUnsafeCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncUnsafeCell<T> {}

static USB_MEM: SyncUnsafeCell<UsbBuffers> = SyncUnsafeCell(UnsafeCell::new(UsbBuffers {
    descs: [UsbEndpointDesc::zero(); NUM_ENDPOINTS],
    out_bufs: [
        AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(),
        AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(),
    ],
    in_bufs: [
        AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(),
        AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(), AlignedBuf::zero(),
    ],
}));

#[derive(Clone, Copy)]
struct EpAlloc {
    out_type: Option<EndpointType>,
    out_size: u16,
    in_type: Option<EndpointType>,
    in_size: u16,
}

impl EpAlloc {
    const fn none() -> Self {
        Self {
            out_type: None,
            out_size: 0,
            in_type: None,
            in_size: 0,
        }
    }
}

fn hw_ep_type(ty: EndpointType) -> u8 {
    match ty {
        EndpointType::Control => 1,
        EndpointType::Isochronous { .. } => 2,
        EndpointType::Bulk => 3,
        EndpointType::Interrupt => 4,
    }
}

fn hw_size_code(max_pkt: u16) -> u32 {
    match max_pkt {
        0..=8 => 0,
        9..=16 => 1,
        17..=32 => 2,
        33..=64 => 3,
        _ => 3,
    }
}

/// SAMR21E18A hardware USB Device Bus for `usb-device`.
pub struct Samr21UsbBus {
    eps: [EpAlloc; NUM_ENDPOINTS],
}

impl Samr21UsbBus {
    pub fn new() -> Self {
        unsafe {
            // Configure PA24 (DM) and PA25 (DP) to PMUX G (0x06), matching samr21Usb.c
            let mask_pa24_25: u32 = (1 << 24) | (1 << 25);
            wr32(PORTA_DIRSET, mask_pa24_25);
            wr32(PORTA_OUTCLR, mask_pa24_25);
            wr32(
                PORTA_WRCONFIG,
                (1 << 31) // HWSEL (upper 16 pins)
                    | (1 << 30) // WRPINCFG
                    | (1 << 28) // WRPMUX
                    | (0x06 << 24) // PMUX G = USB
                    | (1 << 16) // PMUXEN
                    | ((mask_pa24_25 >> 16) & 0xFFFF),
            );

            // Reset USB peripheral
            wr8(USB_CTRLA, 0x01); // SWRST
            for _ in 0..100_000 {
                if (rd8(USB_SYNCBUSY) & 0x01) == 0 && (rd8(USB_CTRLA) & 0x01) == 0 {
                    break;
                }
                service_watchdog();
            }

            // Load factory PADCAL from NVMCTRL_OTP4 + 4 (cmsis nvmctrl.h)
            let otp = rd32(NVMCTRL_OTP4_WORD1);
            let mut transn = ((otp >> 13) & 0x1F) as u16;
            let mut transp = ((otp >> 18) & 0x1F) as u16;
            let mut trim = ((otp >> 23) & 0x07) as u16;
            if transn == 0x1F { transn = 5; }
            if transp == 0x1F { transp = 29; }
            if trim == 0x07 { trim = 3; }
            wr16(USB_PADCAL, transp | (transn << 6) | (trim << 12));

            wr8(USB_QOSCTRL, 0x0F); // High QoS for config + data
            wr32(USB_DESCADD, (&(*USB_MEM.0.get()).descs) as *const _ as u32);
            wr16(USB_CTRLB, 0x0001); // Full speed (SPDCONF=0) + DETACH=1 until enable()
            wr8(USB_CTRLA, 0x06); // MODE=0 (Device), ENABLE=1, RUNSTDBY=1
            for _ in 0..100_000 {
                if (rd8(USB_SYNCBUSY) & 0x02) == 0 {
                    break;
                }
                service_watchdog();
            }
        }
        Self {
            eps: [EpAlloc::none(); NUM_ENDPOINTS],
        }
    }

    /// Gate only this CDC OUT bank's completion interrupt. The latched flag
    /// and packet remain intact until the owner reads and re-arms the bank.
    pub fn set_out_irq(addr: EndpointAddress, enabled: bool) {
        let ep = addr.index();
        if ep != 0 && ep < NUM_ENDPOINTS && addr.is_out() {
            unsafe {
                wr8(if enabled { ep_intenset(ep) } else { ep_intenclr(ep) }, EPINT_TRCPT0);
            }
        }
    }

    fn configure_hardware_endpoints(&self) {
        unsafe {
            let mem = &mut *USB_MEM.0.get();
            for ep in 0..NUM_ENDPOINTS {
                let alloc = self.eps[ep];
                let mut cfg: u8 = 0;
                if let Some(ty) = alloc.out_type {
                    cfg |= hw_ep_type(ty);
                    mem.descs[ep].bank0_out.addr = mem.out_bufs[ep].0.as_ptr() as u32;
                    mem.descs[ep].bank0_out.pcksize = hw_size_code(alloc.out_size) << 28;
                }
                if let Some(ty) = alloc.in_type {
                    cfg |= hw_ep_type(ty) << 4;
                    mem.descs[ep].bank1_in.addr = mem.in_bufs[ep].0.as_ptr() as u32;
                    mem.descs[ep].bank1_in.pcksize = hw_size_code(alloc.in_size) << 28;
                }
                wr8(ep_cfg(ep), cfg);
                wr8(
                    ep_statusclr(ep),
                    EPSTAT_DTGLOUT
                        | EPSTAT_DTGLIN
                        | EPSTAT_BK0RDY
                        | EPSTAT_BK1RDY
                        | EPSTAT_STALLRQ0
                        | EPSTAT_STALLRQ1,
                );
                wr8(ep_intflag(ep), 0xFF);

                let mut inten: u8 = 0;
                if alloc.out_type.is_some() {
                    inten |= EPINT_TRCPT0;
                    if ep == 0 {
                        inten |= EPINT_RXSTP;
                    }
                }
                if alloc.in_type.is_some() {
                    inten |= EPINT_TRCPT1;
                }
                wr8(ep_intenclr(ep), 0xFF);
                if inten != 0 {
                    wr8(ep_intenset(ep), inten);
                }
            }
        }
    }
}

impl UsbBus for Samr21UsbBus {
    fn alloc_ep(
        &mut self,
        ep_dir: UsbDirection,
        ep_addr: Option<EndpointAddress>,
        ep_type: EndpointType,
        max_packet_size: u16,
        _interval: u8,
    ) -> UsbResult<EndpointAddress> {
        if max_packet_size as usize > MAX_PKT_SIZE {
            return Err(UsbError::EndpointMemoryOverflow);
        }
        let chosen = if let Some(addr) = ep_addr {
            addr.index()
        } else {
            let mut found = None;
            for i in 1..NUM_ENDPOINTS {
                let free = match ep_dir {
                    UsbDirection::Out => self.eps[i].out_type.is_none(),
                    UsbDirection::In => self.eps[i].in_type.is_none(),
                };
                if free {
                    found = Some(i);
                    break;
                }
            }
            found.ok_or(UsbError::EndpointOverflow)?
        };

        if chosen >= NUM_ENDPOINTS {
            return Err(UsbError::EndpointOverflow);
        }
        match ep_dir {
            UsbDirection::Out => {
                if self.eps[chosen].out_type.is_some() {
                    return Err(UsbError::InvalidEndpoint);
                }
                self.eps[chosen].out_type = Some(ep_type);
                self.eps[chosen].out_size = max_packet_size;
            }
            UsbDirection::In => {
                if self.eps[chosen].in_type.is_some() {
                    return Err(UsbError::InvalidEndpoint);
                }
                self.eps[chosen].in_type = Some(ep_type);
                self.eps[chosen].in_size = max_packet_size;
            }
        }
        Ok(EndpointAddress::from_parts(chosen, ep_dir))
    }

    fn enable(&mut self) {
        self.configure_hardware_endpoints();
        unsafe {
            wr16(USB_INTFLAG, 0xFFFF);
            wr16(USB_INTENCLR, 0xFFFF);
            // Per SAMD21/SAMR21 dcd_samd.c: enable only EORST initially; SUSPEND is enabled
            // after SET_ADDRESS and WAKEUP only while suspended to avoid continuous IRQ storms.
            wr16(USB_INTENSET, INTFLAG_EORST);
            wr16(USB_CTRLB, 0x0000); // Clear DETACH -> attach D+ pull-up!
        }
    }

    fn reset(&self) {
        unsafe {
            wr16(USB_INTENCLR, INTFLAG_SUSPEND | INTFLAG_WAKEUP);
            wr8(USB_DADD, 0x80); // ADDEN=1, DADD=0
        }
        self.configure_hardware_endpoints();
    }

    fn set_device_address(&self, addr: u8) {
        unsafe {
            wr8(USB_DADD, 0x80 | (addr & 0x7F));
            wr16(USB_INTFLAG, INTFLAG_SUSPEND);
            wr16(USB_INTENSET, INTFLAG_SUSPEND);
        }
    }

    fn write(&self, ep_addr: EndpointAddress, buf: &[u8]) -> UsbResult<usize> {
        let ep = ep_addr.index();
        if ep >= NUM_ENDPOINTS || buf.len() > MAX_PKT_SIZE {
            return Err(UsbError::BufferOverflow);
        }
        unsafe {
            if (rd8(ep_status(ep)) & EPSTAT_BK1RDY) != 0 {
                return Err(UsbError::WouldBlock);
            }
            let mem = &mut *USB_MEM.0.get();
            mem.in_bufs[ep].0[..buf.len()].copy_from_slice(buf);
            let sz_code = hw_size_code(self.eps[ep].in_size);
            mem.descs[ep].bank1_in.addr = mem.in_bufs[ep].0.as_ptr() as u32;
            mem.descs[ep].bank1_in.pcksize = (sz_code << 28) | (buf.len() as u32 & 0x3FFF);
            compiler_fence(Ordering::SeqCst);
            wr8(ep_intflag(ep), EPINT_TRCPT1);
            wr8(ep_statusset(ep), EPSTAT_BK1RDY);
        }
        Ok(buf.len())
    }

    fn read(&self, ep_addr: EndpointAddress, buf: &mut [u8]) -> UsbResult<usize> {
        let ep = ep_addr.index();
        if ep >= NUM_ENDPOINTS {
            return Err(UsbError::InvalidEndpoint);
        }
        unsafe {
            let flags = rd8(ep_intflag(ep));
            let is_setup = ep == 0 && (flags & EPINT_RXSTP) != 0;
            let is_out = (flags & EPINT_TRCPT0) != 0;
            if !is_setup && !is_out {
                return Err(UsbError::WouldBlock);
            }
            compiler_fence(Ordering::SeqCst);
            let mem = &mut *USB_MEM.0.get();
            let count = (mem.descs[ep].bank0_out.pcksize & 0x3FFF) as usize;
            if count > buf.len() {
                return Err(UsbError::BufferOverflow);
            }
            buf[..count].copy_from_slice(&mem.out_bufs[ep].0[..count]);
            mem.descs[ep].bank0_out.pcksize = hw_size_code(self.eps[ep].out_size) << 28;
            if is_setup {
                wr8(ep_intflag(ep), EPINT_RXSTP | EPINT_TRCPT0);
                // Clear any previous EP0 IN/OUT stall on new SETUP packet
                wr8(ep_statusclr(0), EPSTAT_STALLRQ0 | EPSTAT_STALLRQ1);
            } else if is_out {
                wr8(ep_intflag(ep), EPINT_TRCPT0);
            }
            // Re-arm OUT bank 0 by clearing BK0RDY
            wr8(ep_statusclr(ep), EPSTAT_BK0RDY);
            Ok(count)
        }
    }

    fn set_stalled(&self, ep_addr: EndpointAddress, stalled: bool) {
        let ep = ep_addr.index();
        if ep >= NUM_ENDPOINTS {
            return;
        }
        let bit = if ep_addr.is_in() {
            EPSTAT_STALLRQ1
        } else {
            EPSTAT_STALLRQ0
        };
        unsafe {
            if stalled {
                wr8(ep_statusset(ep), bit);
            } else {
                wr8(ep_statusclr(ep), bit);
            }
        }
    }

    fn is_stalled(&self, ep_addr: EndpointAddress) -> bool {
        let ep = ep_addr.index();
        if ep >= NUM_ENDPOINTS {
            return false;
        }
        let bit = if ep_addr.is_in() {
            EPSTAT_STALLRQ1
        } else {
            EPSTAT_STALLRQ0
        };
        unsafe { (rd8(ep_status(ep)) & bit) != 0 }
    }

    fn suspend(&self) {}
    fn resume(&self) {}

    fn poll(&self) -> PollResult {
        unsafe {
            let intflag = rd16(USB_INTFLAG) & rd16(USB_INTENSET);
            if (intflag & INTFLAG_EORST) != 0 {
                wr16(USB_INTFLAG, INTFLAG_EORST);
                wr16(USB_INTENCLR, INTFLAG_SUSPEND | INTFLAG_WAKEUP);
                return PollResult::Reset;
            }
            if (intflag & INTFLAG_SUSPEND) != 0 {
                wr16(USB_INTFLAG, INTFLAG_SUSPEND);
                wr16(USB_INTFLAG, INTFLAG_WAKEUP);
                wr16(USB_INTENSET, INTFLAG_WAKEUP);
                return PollResult::Suspend;
            }
            if (intflag & INTFLAG_WAKEUP) != 0 {
                wr16(USB_INTFLAG, INTFLAG_WAKEUP);
                wr16(USB_INTENCLR, INTFLAG_WAKEUP);
                return PollResult::Resume;
            }

            let summary = rd16(USB_EPINTSMRY);
            if summary == 0 {
                return PollResult::None;
            }

            let mut ep_out: u16 = 0;
            let mut ep_in_complete: u16 = 0;
            let mut ep_setup: u16 = 0;

            let mut rem = summary & ((1u16 << NUM_ENDPOINTS) - 1);
            while rem != 0 {
                let ep = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let f = rd8(ep_intflag(ep));
                if ep == 0 && (f & EPINT_RXSTP) != 0 {
                    ep_setup |= 1 << ep;
                } else if (f & EPINT_TRCPT0) != 0 {
                    ep_out |= 1 << ep;
                }
                if (f & EPINT_TRCPT1) != 0 {
                    wr8(ep_intflag(ep), EPINT_TRCPT1);
                    ep_in_complete |= 1 << ep;
                }
            }

            if ep_out != 0 || ep_in_complete != 0 || ep_setup != 0 {
                PollResult::Data {
                    ep_out,
                    ep_in_complete,
                    ep_setup,
                }
            } else {
                PollResult::None
            }
        }
    }
}
