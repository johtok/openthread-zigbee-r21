/* USB-only boot handoff diagnostic. */
#include "samr21.h"
#include "samr21Usb.h"
#include "tusb.h"

static struct {
    uint32_t did, osc8m, dfllctrl, gclk_genctrl, gclk_clkctrl;
    uint32_t ahbmask, apbbmask;
    uint8_t rcause, wdt_ctrl, wdt_config, wdt_ewctrl, boot_flag;
} snapshot;
static char line[384];
static uint16_t length, offset;
static uint32_t sequence;
static const uint8_t reset_signature[] = {
    0xc0, 0x0b, 0x03, 0x00, 0x0c, 0x00, 0x05, 0x00,
    0x26, 0x02, 0x00, 0x00, 0x00
};
static uint8_t reset_match;

/* Native register model intercepts volatile MMIO; target uses its CMSIS access widths. */
#ifndef BP_READ
#define BP_READ(reg) (reg)
#define BP_WRITE(reg, value) ((reg) = (value))
#endif
#define BP_SELECT(reg, id) BP_WRITE(*(volatile uint8_t *)&(reg), (id))
#define BP_BUDGET 1000000u
#define BP_USB_GEN 7u

enum bootprobe_failure {
    BP_OK, BP_WDT_WINDOW, BP_OSC8M, BP_GCLK_IDLE, BP_MAIN_OSC8M,
    BP_USB_LOCKED, BP_USB_DISABLE, BP_DFLL_ENABLE, BP_DFLL_CAL,
    BP_DFLL_MUL, BP_USB_GENERATOR, BP_USB_CHANNEL, BP_BUS_CLOCKS,
    BP_DFLL_RECOVERY, BP_FLASH_TIMING, BP_MAIN_DFLL, BP_USB_RESET, BP_USB_ENABLE
};
/* Debugger/RAM only, valid while this app is running; not a USB error record. */
static volatile enum bootprobe_failure bootprobe_failure;

void bootprobe_watchdog_service(void)
{
    if ((snapshot.wdt_ctrl & (WDT_CTRL_ENABLE | WDT_CTRL_ALWAYSON)) &&
        !(snapshot.wdt_ctrl & WDT_CTRL_WEN) && !WDT->STATUS.bit.SYNCBUSY)
        BP_WRITE(WDT->CLEAR.reg, WDT_CLEAR_CLEAR_KEY_Val);
}

static void bootprobe_park(enum bootprobe_failure reason)
{
    bootprobe_failure = reason;
    for (;;) {
        bootprobe_watchdog_service();
        __NOP();
    }
}

void bootprobe_usb_sync_failed(bool enabling)
{
    bootprobe_park(enabling ? BP_USB_ENABLE : BP_USB_RESET);
}

static bool wait_gclk(void)
{
    for (uint32_t n = BP_BUDGET; n; --n) {
        if (!(BP_READ(GCLK->STATUS.reg) & GCLK_STATUS_SYNCBUSY)) return true;
        bootprobe_watchdog_service();
    }
    return false;
}

static bool wait_sysctrl(uint32_t flag)
{
    for (uint32_t n = BP_BUDGET; n; --n) {
        if (BP_READ(SYSCTRL->PCLKSR.reg) & flag) return true;
        bootprobe_watchdog_service();
    }
    return false;
}

static bool generator_source(uint8_t id, uint32_t source)
{
    uint32_t control = id | source | GCLK_GENCTRL_GENEN;
    BP_WRITE(GCLK->GENCTRL.reg, control);
    return wait_gclk();
}

static bool generator_divider(uint8_t id, uint32_t div)
{
    uint32_t control = id | GCLK_GENDIV_DIV(div);
    BP_WRITE(GCLK->GENDIV.reg, control);
    return wait_gclk();
}

static enum bootprobe_failure configure_usb_clock(void)
{
    if ((snapshot.wdt_ctrl & (WDT_CTRL_ENABLE | WDT_CTRL_ALWAYSON)) &&
        (snapshot.wdt_ctrl & WDT_CTRL_WEN)) return BP_WDT_WINDOW;
    bootprobe_watchdog_service();
    /* Hand off CPU/AHB to OSC8M before changing an inherited DFLL. Preserve factory trim. */
    const uint32_t osc = ((SYSCTRL->OSC8M.reg & SYSCTRL_OSC8M_MASK) &
                          ~(SYSCTRL_OSC8M_PRESC_Msk | SYSCTRL_OSC8M_ONDEMAND)) | SYSCTRL_OSC8M_ENABLE;
    BP_WRITE(SYSCTRL->OSC8M.reg, osc);
    if (!wait_sysctrl(SYSCTRL_PCLKSR_OSC8MRDY)) return BP_OSC8M;
    if (!wait_gclk()) return BP_GCLK_IDLE;
    if (!generator_source(0, GCLK_GENCTRL_SRC_OSC8M) || !generator_divider(0, 2)) return BP_MAIN_OSC8M;

    BP_SELECT(GCLK->CLKCTRL.reg, GCLK_CLKCTRL_ID_USB_Val);
    uint16_t inherited = GCLK->CLKCTRL.reg;
    if (inherited & GCLK_CLKCTRL_WRTLOCK) return BP_USB_LOCKED;
    if (inherited & GCLK_CLKCTRL_CLKEN) {
        /* Route to running GCLK0 while clearing CLKEN so sync cannot stall on a stopped generator. */
        BP_WRITE(GCLK->CLKCTRL.reg, GCLK_CLKCTRL_ID_USB_Val | GCLK_CLKCTRL_GEN(0));
        if (!wait_gclk() || (GCLK->CLKCTRL.reg & GCLK_CLKCTRL_CLKEN)) return BP_USB_DISABLE;
    }

    /* Atmel-42223G §15.6.7 and erratum 9905: clear ONDEMAND and enable open-loop FIRST
     * (DFLLRDY is 0 while disabled), then configure calibration/multiplier/USBCRM on OSC8M. */
    BP_WRITE(SYSCTRL->DFLLCTRL.reg, SYSCTRL_DFLLCTRL_ENABLE);
    if (!wait_sysctrl(SYSCTRL_PCLKSR_DFLLRDY)) return BP_DFLL_ENABLE;
    uint32_t coarse = (*(const volatile uint32_t *)FUSES_DFLL48M_COARSE_CAL_ADDR &
                       FUSES_DFLL48M_COARSE_CAL_Msk) >> FUSES_DFLL48M_COARSE_CAL_Pos;
    if (coarse == (FUSES_DFLL48M_COARSE_CAL_Msk >> FUSES_DFLL48M_COARSE_CAL_Pos)) return BP_DFLL_CAL;
    /* Open-loop startup point characterized in table 42-39. */
    uint32_t calibration = SYSCTRL_DFLLVAL_COARSE(coarse) | SYSCTRL_DFLLVAL_FINE(512u);
    BP_WRITE(SYSCTRL->DFLLVAL.reg, calibration);
    if (!wait_sysctrl(SYSCTRL_PCLKSR_DFLLRDY)) return BP_DFLL_CAL;
    /* USBCRM uses the 1 kHz SOF reference with fixed COARSE; FSTEP=10 (table 42-40). */
    const uint32_t mul = SYSCTRL_DFLLMUL_MUL(48000u) | SYSCTRL_DFLLMUL_FSTEP(10u);
    BP_WRITE(SYSCTRL->DFLLMUL.reg, mul);
    if (!wait_sysctrl(SYSCTRL_PCLKSR_DFLLRDY)) return BP_DFLL_MUL;
    /* Switch DFLL to USBCRM (WAITLOCK=0) while CPU is still safely on OSC8M; USB is not
     * enabled/suspended yet (erratum 11938 applies after USB suspend). No unsynced DFLL reads. */
    const uint16_t recovery = SYSCTRL_DFLLCTRL_ENABLE | SYSCTRL_DFLLCTRL_MODE |
                              SYSCTRL_DFLLCTRL_USBCRM | SYSCTRL_DFLLCTRL_CCDIS;
    BP_WRITE(SYSCTRL->DFLLCTRL.reg, recovery);
    if (!wait_sysctrl(SYSCTRL_PCLKSR_DFLLRDY)) return BP_DFLL_RECOVERY;

    if (!generator_divider(BP_USB_GEN, 0) || !generator_source(BP_USB_GEN, GCLK_GENCTRL_SRC_DFLL48M))
        return BP_USB_GENERATOR;
    const uint16_t route = GCLK_CLKCTRL_ID_USB_Val | GCLK_CLKCTRL_GEN(BP_USB_GEN);
    BP_WRITE(GCLK->CLKCTRL.reg, route);
    if (!wait_gclk()) return BP_USB_CHANNEL;
    BP_WRITE(GCLK->CLKCTRL.reg, route | GCLK_CLKCTRL_CLKEN);
    if (!wait_gclk()) return BP_USB_CHANNEL;

    /* §29.5.3 USB needs >=8 MHz AHB; OSC8M alone has no tolerance margin.
     * Use the calibrated internal DFLL through GCLK0 /2 (24 MHz), USB through GCLK7 /1 (48 MHz).
     * Increase flash READ wait states if needed; no NVM command or array write. */
    if ((NVMCTRL->CTRLB.reg & NVMCTRL_CTRLB_RWS_Msk) < NVMCTRL_CTRLB_RWS_HALF)
        BP_WRITE(NVMCTRL->CTRLB.reg, NVMCTRL->CTRLB.reg | NVMCTRL_CTRLB_RWS_HALF);
    if ((NVMCTRL->CTRLB.reg & NVMCTRL_CTRLB_RWS_Msk) < NVMCTRL_CTRLB_RWS_HALF) return BP_FLASH_TIMING;
    if (!generator_source(0, GCLK_GENCTRL_SRC_DFLL48M)) return BP_MAIN_DFLL;
    BP_WRITE(PM->CPUSEL.reg, PM_CPUSEL_CPUDIV_DIV1);
    BP_WRITE(PM->APBBSEL.reg, PM_APBBSEL_APBBDIV_DIV1);
    BP_WRITE(PM->AHBMASK.reg, PM->AHBMASK.reg | PM_AHBMASK_USB);
    BP_WRITE(PM->APBBMASK.reg, PM->APBBMASK.reg | PM_APBBMASK_USB);
    if (PM->CPUSEL.reg != PM_CPUSEL_CPUDIV_DIV1 || PM->APBBSEL.reg != PM_APBBSEL_APBBDIV_DIV1 ||
        !(PM->AHBMASK.reg & PM_AHBMASK_USB) || !(PM->APBBMASK.reg & PM_APBBMASK_USB)) return BP_BUS_CLOCKS;
    return BP_OK;
}
static void text(const char *value)
{
    while (*value && length < sizeof(line)) line[length++] = *value++;
}
static void field(const char *name, uint32_t value, unsigned digits)
{
    static const char hex[] = "0123456789ABCDEF";
    text(name);
    for (unsigned i = digits; i; --i)
        if (length < sizeof(line)) line[length++] = hex[(value >> ((i-1)*4)) & 15];
}
static void make_line(void)
{
    length = offset = 0;
    text("\nBOOT ");
    field("seq=", sequence++, 8);
    field(" did=", snapshot.did, 8);
    field(" rcause=", snapshot.rcause, 2);
    field(" wdt_ctrl=", snapshot.wdt_ctrl, 2);
    field(" wdt_config=", snapshot.wdt_config, 2);
    field(" wdt_ewctrl=", snapshot.wdt_ewctrl, 2);
    field(" osc8m=", snapshot.osc8m, 8);
    field(" dfllctrl=", snapshot.dfllctrl, 8);
    field(" gclk_genctrl=", snapshot.gclk_genctrl, 8);
    field(" gclk_clkctrl=", snapshot.gclk_clkctrl, 4);
    field(" ahbmask=", snapshot.ahbmask, 8);
    field(" apbbmask=", snapshot.apbbmask, 8);
    field(" boot_flag=", snapshot.boot_flag, 2);
    text(" clock_v=1 clock_path=dfll_usbcrm_g7_main_div2\n");
}
int main(void)
{
    /* Snapshot before this application changes peripheral state. */
    snapshot.did = DSU->DID.reg;
    snapshot.rcause = PM->RCAUSE.reg;
    snapshot.wdt_ctrl = WDT->CTRL.reg;
    snapshot.wdt_config = WDT->CONFIG.reg;
    snapshot.wdt_ewctrl = WDT->EWCTRL.reg;
    snapshot.osc8m = SYSCTRL->OSC8M.reg;
    snapshot.dfllctrl = SYSCTRL->DFLLCTRL.reg;
    snapshot.gclk_genctrl = GCLK->GENCTRL.reg;
    snapshot.gclk_clkctrl = GCLK->CLKCTRL.reg;
    snapshot.ahbmask = PM->AHBMASK.reg;
    snapshot.apbbmask = PM->APBBMASK.reg;
    snapshot.boot_flag = host_boot_flag_read();
    NVIC->ICER[0] = 0xffffffffu;
    NVIC->ICPR[0] = 0xffffffffu;
    SysTick->CTRL = 0;
    SysTick->VAL = 0;
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk | SCB_ICSR_PENDSVCLR_Msk;
    enum bootprobe_failure clock = configure_usb_clock();
    if (clock != BP_OK) bootprobe_park(clock);
    samr21Usb_init();
    tusb_init();
    __enable_irq();
    bool was_connected = false;
    bool line_sent = false;
    uint16_t last_frame = 0;
    for (;;) {
        bootprobe_watchdog_service();
        tud_task();
        if (!tud_mounted()) reset_match = 0;
        uint8_t input[64];
        uint32_t count = tud_cdc_read(input, sizeof(input));
        for (uint32_t i = 0; i < count; ++i) {
            if (input[i] == reset_signature[reset_match]) {
                if (++reset_match == sizeof(reset_signature)) NVIC_SystemReset();
            } else reset_match = input[i] == reset_signature[0] ? 1 : 0;
        }
        bool connected = tud_cdc_connected();
        if (!connected) {
            if (was_connected) tud_cdc_write_clear();
            offset = length = 0;
            line_sent = false;
        } else {
            uint16_t frame = USB->DEVICE.FNUM.bit.FNUM & 0x7ffu;
            if (offset == length &&
                (!line_sent || ((frame - last_frame) & 0x7ffu) >= 1000u)) {
                make_line();
            }
            if (offset < length) {
                offset += tud_cdc_write(line + offset, length - offset);
                tud_cdc_write_flush();
                if (offset == length) {
                    last_frame = frame;
                    line_sent = true;
                }
            }
        }
        was_connected = connected;
    }
}
