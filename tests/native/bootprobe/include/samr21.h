#ifndef SAMR21_H
#define SAMR21_H
#include <stdint.h>
typedef struct { volatile uint32_t reg; } reg32_t;
typedef struct { volatile uint16_t reg; } reg16_t;
typedef struct { volatile uint8_t reg; } reg8_t;
typedef struct { volatile uint32_t SYNCBUSY:1; } syncbits_t;
typedef struct { volatile uint32_t reg; struct { volatile uint32_t USB_:1; } bit; } maskreg_t;
typedef struct { volatile uint32_t FNUM:11; } fnum_t;
typedef struct { reg32_t DID; } dsu_t;
typedef struct { reg32_t RCAUSE; maskreg_t AHBMASK, APBBMASK; reg8_t CPUSEL, APBBSEL; } pm_t;
typedef struct { reg8_t CTRL, CONFIG, EWCTRL, CLEAR; struct { syncbits_t bit; } STATUS; } wdt_t;
typedef struct { reg32_t OSC8M, PCLKSR, DFLLVAL, DFLLMUL; reg16_t DFLLCTRL; } sysctrl_t;
typedef struct { reg32_t GENCTRL, GENDIV; reg16_t CLKCTRL; union { volatile uint8_t reg; syncbits_t bit; } STATUS; } gclk_t;
typedef struct { reg32_t CTRLB; } nvm_t;
typedef struct { volatile uint32_t ICER[1], ICPR[1]; } nvic_t;
typedef struct { volatile uint32_t CTRL, VAL; } systick_t;
typedef struct { volatile uint32_t ICSR; } scb_t;
typedef struct { struct { struct { fnum_t bit; } FNUM; } DEVICE; } usb_t;
extern dsu_t *DSU; extern pm_t *PM; extern wdt_t *WDT; extern sysctrl_t *SYSCTRL; extern gclk_t *GCLK; extern nvic_t *NVIC; extern systick_t *SysTick; extern scb_t *SCB; extern usb_t *USB;
#define NVIC_SystemReset host_system_reset
#define GCLK_CLKCTRL_ID_USB_Val 6u
#define GCLK_CLKCTRL_CLKEN (1u << 14)
/* Values from the pinned SAMR21 CMSIS headers, not synthetic masks. */
#define GCLK_CLKCTRL_WRTLOCK (1u << 15)
#define GCLK_CLKCTRL_GEN(n) ((n) << 8)
#define GCLK_STATUS_SYNCBUSY 0x80u
#define GCLK_GENCTRL_SRC_OSC8M (6u << 8)
#define GCLK_GENCTRL_SRC_DFLL48M (7u << 8)
#define GCLK_GENCTRL_GENEN (1u << 16)
#define GCLK_GENCTRL_MASK 0x003f1f0fu
#define GCLK_GENDIV_DIV(n) ((n) << 8)
#define GCLK_GENDIV_MASK 0x00ffff0fu
#define SYSCTRL_PCLKSR_OSC8MRDY 8u
#define SYSCTRL_PCLKSR_DFLLRDY 16u
#define SYSCTRL_OSC8M_ENABLE 2u
#define SYSCTRL_OSC8M_PRESC_Msk 0x300u
#define SYSCTRL_OSC8M_ONDEMAND 0x80u
#define SYSCTRL_OSC8M_MASK 0xcfff03c2u
#define SYSCTRL_DFLLCTRL_ENABLE 2u
#define SYSCTRL_DFLLCTRL_MODE 4u
#define SYSCTRL_DFLLCTRL_USBCRM 0x20u
#define SYSCTRL_DFLLCTRL_CCDIS 0x100u
#define SYSCTRL_DFLLCTRL_MASK 0xffeu
#define SYSCTRL_DFLLVAL_COARSE(n) ((n) << 10)
#define SYSCTRL_DFLLVAL_FINE(n) (n)
#define SYSCTRL_DFLLVAL_COARSE_Msk 0xfc00u
#define SYSCTRL_DFLLVAL_FINE_Msk 0x3ffu
#define SYSCTRL_DFLLMUL_MUL(n) (n)
#define SYSCTRL_DFLLMUL_FSTEP(n) ((n) << 16)
#define PM_CPUSEL_CPUDIV_DIV1 0u
#define PM_APBBSEL_APBBDIV_DIV1 0u
#define PM_AHBMASK_USB 0x40u
#define PM_APBBMASK_USB 0x20u
#define NVMCTRL_CTRLB_RWS_Msk 0x1eu
#define NVMCTRL_CTRLB_RWS_HALF 2u
extern nvm_t *NVMCTRL;
extern uint32_t factory_coarse;
#define FUSES_DFLL48M_COARSE_CAL_ADDR (&factory_coarse)
#define FUSES_DFLL48M_COARSE_CAL_Pos 26u
#define FUSES_DFLL48M_COARSE_CAL_Msk (0x3fu << 26)
#define WDT_CTRL_ENABLE 2u
#define WDT_CTRL_WEN 4u
#define WDT_CTRL_ALWAYSON 0x80u
#ifndef __NOP
#define __NOP() ((void)0)
#endif
#define WDT_CLEAR_CLEAR_KEY_Val 0xa5u
#define WDT_CLEAR_CLEAR_KEY_Pos 0
#define SCB_ICSR_PENDSTCLR_Msk (1u << 25)
#define SCB_ICSR_PENDSVCLR_Msk (1u << 27)
static inline void __enable_irq(void) {}
#endif
