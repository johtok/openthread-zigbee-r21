pub mod clocks;
pub mod nvm;
pub mod spi_rf;
pub mod usb;

/// Exact 13-byte GCFFlasher reset-to-bootloader sequence monitored on both CDC 0 and CDC 1.
const GCF_RESET_SEQ: [u8; 13] = [
    0xc0, 0x0b, 0x03, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x26, 0x02, 0x00, 0x00, 0x00,
];

/// Streaming matcher for the 13-byte GCFFlasher bootloader reset command.
/// Works regardless of DTR state so adapter recovery/reflashing is always available.
pub struct GcfResetDetector {
    matched: usize,
}

impl GcfResetDetector {
    pub const fn new() -> Self {
        Self { matched: 0 }
    }

    pub fn reset(&mut self) {
        self.matched = 0;
    }

    /// Feed one USB RX byte; returns `true` if the full 13-byte reset signature matched.
    pub fn feed(&mut self, byte: u8) -> bool {
        if byte == GCF_RESET_SEQ[self.matched] {
            self.matched += 1;
            if self.matched == GCF_RESET_SEQ.len() {
                self.matched = 0;
                return true;
            }
        } else if byte == GCF_RESET_SEQ[0] {
            self.matched = 1;
        } else {
            self.matched = 0;
        }
        false
    }
}

/// Trigger a clean Cortex-M0+ NVIC system reset (entering ConBee II vendor bootloader).
pub fn system_reset() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}
