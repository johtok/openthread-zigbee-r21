/* Register-level startup contract. Not an oscillator or USB bus simulator. */
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "samr21.h"
#include "tusb.h"

static dsu_t dsu; static pm_t pm; static wdt_t wdt; static sysctrl_t sysctrl;
static gclk_t gclk; static nvic_t nvic; static systick_t systick; static scb_t scb; static usb_t usb;
static nvm_t nvm;
dsu_t *DSU=&dsu; pm_t *PM=&pm; wdt_t *WDT=&wdt; sysctrl_t *SYSCTRL=&sysctrl;
gclk_t *GCLK=&gclk; nvic_t *NVIC=&nvic; systick_t *SysTick=&systick; scb_t *SCB=&scb; usb_t *USB=&usb;
nvm_t *NVMCTRL=&nvm;
uint32_t factory_coarse = 31u << 26;

static enum { READY, OSC_STUCK, DFLL_STUCK, GCLK_STUCK, GCLK_WRITE_STUCK,
              LOCKED, MASK_BLOCKED, WDT_BUSY, WDT_WINDOW } scenario;
static jmp_buf escape;
static unsigned attaches, tasks, polls, clears, osc_delay, dfll_delay, gclk_delay;
static uint32_t generators[8], dividers[8];
static uint16_t usb_channel;

static uint32_t model_read(volatile void *address, uint32_t value)
{
    if (address == &sysctrl.PCLKSR.reg) {
        if (++polls > 2000000) assert(0 && "unbounded SYSCTRL wait");
        return ((osc_delay && --osc_delay == 0 && scenario != OSC_STUCK) || (value & 8) ? 8u : 0u)
             | ((dfll_delay && --dfll_delay == 0 && scenario != DFLL_STUCK) || (value & 16) ? 16u : 0u);
    }
    if (address == &gclk.STATUS.reg) {
        if (++polls > 2000000) assert(0 && "unbounded GCLK wait");
        if (scenario == GCLK_STUCK || (gclk_delay && scenario == GCLK_WRITE_STUCK) ||
            (gclk_delay && --gclk_delay)) return 0x80;
    }
    return value;
}

static void model_write(volatile void *address, size_t width, uint32_t value)
{
    if (address == &sysctrl.OSC8M.reg) osc_delay = 3;
    if (address == &sysctrl.DFLLCTRL.reg || address == &sysctrl.DFLLVAL.reg || address == &sysctrl.DFLLMUL.reg) {
        if (address == &sysctrl.DFLLCTRL.reg && !(sysctrl.DFLLCTRL.reg & 2u)) {
            /* Erratum 9905: initial enable clears ONDEMAND while DFLLRDY is still 0. */
            assert(value == 2u && "must clear ONDEMAND and enable open-loop first");
        } else {
            assert((sysctrl.PCLKSR.reg & 16) && "DFLL write during synchronization");
            if (address == &sysctrl.DFLLCTRL.reg) {
                /* Must switch to USBCRM while CPU/GCLK0 is still safely on OSC8M. */
                assert((generators[0] & 0x1f00u) == GCLK_GENCTRL_SRC_OSC8M &&
                       "configure DFLL USBCRM before switching GCLK0 to DFLL");
            } else {
                assert(sysctrl.DFLLCTRL.reg == 2u);
            }
        }
        sysctrl.PCLKSR.reg &= ~16u;
        dfll_delay = 3;
    }
    if (address == &gclk.CLKCTRL.reg || address == &gclk.GENCTRL.reg || address == &gclk.GENDIV.reg) {
        assert(!gclk_delay && scenario != GCLK_STUCK);
        if (width > 1) gclk_delay = 3;
        if (address == &gclk.CLKCTRL.reg) {
            assert((value & 0x3f) == 6);
            if (width > 1) {
                assert(!(usb_channel & 0x8000) && "do not write a locked channel");
                if (usb_channel & 0x4000) {
                    /* Disabling an enabled channel may switch to running GCLK0 while clearing CLKEN. */
                    assert(!(value & 0x4000) && "must disable before changing enabled channel");
                }
                usb_channel = value;
            }
            value = usb_channel;
            width = 2;
        } else {
            unsigned id = value & 0xf;
            assert(id == 0 || id == 7);
            uint32_t *banks = address == &gclk.GENCTRL.reg ? generators : dividers;
            if (width > 1) banks[id] = value;
            value = banks[id];
            width = 4;
        }
    }
    if (address == &pm.APBBMASK.reg && scenario == MASK_BLOCKED) return;
    if (address == &wdt.CLEAR.reg) {
        assert(!wdt.STATUS.bit.SYNCBUSY && !(wdt.CTRL.reg & 4) && value == 0xa5);
        ++clears;
    }
    switch (width) {
    case 1: *(volatile uint8_t *)address = value; break;
    case 2: *(volatile uint16_t *)address = value; break;
    case 4: *(volatile uint32_t *)address = value; break;
    default: assert(0);
    }
}

/* Latch ready once delays expire. Model reads are otherwise side-effect free. */
static uint32_t read_and_latch(volatile void *address, uint32_t value)
{
    uint32_t result = model_read(address, value);
    if (address == &sysctrl.PCLKSR.reg) sysctrl.PCLKSR.reg = result;
    return result;
}
#define BP_READ(reg) read_and_latch(&(reg), (reg))
#define BP_WRITE(reg, value) model_write(&(reg), sizeof(reg), (value))
/* Observe terminal park, not a test-only exit from a production wait. */
#undef __NOP
#define __NOP() longjmp(escape, 1)

static uint8_t host_boot_flag_read(void) { return 0x5a; }
void host_system_reset(void) { longjmp(escape, 2); }
void samr21Usb_init(void)
{
    assert(sysctrl.DFLLCTRL.reg & 2u && "DFLL must run before USB init");
    assert((sysctrl.DFLLCTRL.reg & 0xffe) == 0x126);
    assert(sysctrl.DFLLVAL.reg == ((31u << 10) | 512u));
    assert(sysctrl.DFLLMUL.reg == ((10u << 16) | 48000u));
    assert(generators[7] == 0x10707 && dividers[7] == 7);
    assert(generators[0] == 0x10700 && dividers[0] == 0x200);
    assert(usb_channel == 0x4706 && !gclk_delay);
    assert((pm.AHBMASK.reg & 0x40) && (pm.APBBMASK.reg & 0x20));
    assert(pm.CPUSEL.reg == 0 && pm.APBBSEL.reg == 0);
    assert(nvm.CTRLB.reg == 0x82);
    assert(usb.DEVICE.FNUM.bit.FNUM == 0);
    ++attaches;
}
void tusb_init(void) { assert(attaches == 1); ++attaches; }
void tud_task(void) { if (++tasks == 32) longjmp(escape, 3); }
bool tud_mounted(void) { return false; }
bool tud_cdc_connected(void) { return false; }
uint32_t tud_cdc_read(void *dst, uint32_t cap) { (void)dst; (void)cap; return 0; }
uint32_t tud_cdc_write(void const *src, uint32_t n) { (void)src; (void)n; assert(0); return 0; }
void tud_cdc_write_flush(void) { assert(0); }
void tud_cdc_write_clear(void) { assert(0); }

#define main bootprobe_main
#include "probe_test.c"
#undef main

static void run(int which, enum bootprobe_failure expected, bool fed)
{
    const bool success = expected == BP_OK;
    scenario = which;
    bootprobe_failure = BP_OK;
    nvm.CTRLB.reg = 0x80; /* Startup MANW bit survives read-timing change. */
    attaches = tasks = clears = polls = osc_delay = dfll_delay = gclk_delay = 0;
    memset(&sysctrl, 0, sizeof(sysctrl));
    memset(&gclk, 0, sizeof(gclk));
    memset(&wdt, 0, sizeof(wdt));
    pm.AHBMASK.reg = pm.APBBMASK.reg = 0;
    pm.CPUSEL.reg = pm.APBBSEL.reg = 3;
    /* Inherited USB selects generator 5 and is disabled, or locked to an enabled wrong generator. */
    usb_channel = which == LOCKED ? 0xc506 : which == WDT_BUSY ? 0x4506 : 0x0506;
    generators[7] = 0x10607;
    dividers[7] = 0x807;
    /* True reset/disabled-DFLL handoff: ONDEMAND=1, ENABLE=0, DFLLRDY=0. */
    sysctrl.DFLLCTRL.reg = 0x80;
    sysctrl.PCLKSR.reg = 0;
    wdt.CTRL.reg = which == WDT_WINDOW ? 6 : 2;
    wdt.STATUS.bit.SYNCBUSY = which == WDT_BUSY;
    int result = setjmp(escape);
    if (!result) bootprobe_main();
    assert(result == (success ? 3 : 1));
    assert(bootprobe_failure == expected);
    assert(attaches == (success ? 2u : 0u) && tasks == (success ? 32u : 0u));
    assert((clears > 0) == fed);
    assert(wdt.CTRL.reg == (which == WDT_WINDOW ? 6u : 2u));
}

int main(void)
{
    run(READY, BP_OK, true);
    run(OSC_STUCK, BP_OSC8M, true);
    run(DFLL_STUCK, BP_DFLL_ENABLE, true);
    run(GCLK_STUCK, BP_GCLK_IDLE, true);
    run(GCLK_WRITE_STUCK, BP_MAIN_OSC8M, true);
    run(LOCKED, BP_USB_LOCKED, true);
    run(MASK_BLOCKED, BP_BUS_CLOCKS, true);
    run(WDT_BUSY, BP_OK, false);
    run(WDT_WINDOW, BP_WDT_WINDOW, false);
    puts("PASS gated USB attach without SOF; bounded OSC/DFLL/GCLK; locked route; masks; watchdog normal/busy/windowed");
    return 0;
}
