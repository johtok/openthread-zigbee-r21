#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "samr21.h"
#include "tusb.h"
static dsu_t dsu; static pm_t pm; static wdt_t wdt; static sysctrl_t sysctrl; static gclk_t gclk; static nvic_t nvic; static systick_t systick; static scb_t scb; static usb_t usb;
dsu_t *DSU=&dsu; pm_t *PM=&pm; wdt_t *WDT=&wdt; sysctrl_t *SYSCTRL=&sysctrl; gclk_t *GCLK=&gclk; nvic_t *NVIC=&nvic; systick_t *SysTick=&systick; scb_t *SCB=&scb; usb_t *USB=&usb;
static jmp_buf escape; static int reset_seen, iter, clear_count, init_count; static int mounted=1, connected=1; static uint16_t frame=2040; static uint8_t in[64]; static uint32_t in_count; static char out[8192]; static size_t out_n; static int write_cap=64;
static void check_line_bound(void);
static uint8_t host_boot_flag_read(void) { return 0x5a; }
void host_system_reset(void) { reset_seen++; longjmp(escape, 2); }
void samr21Usb_init(void) { init_count++; }
void tusb_init(void) { init_count++; }
#define SIG {0xc0,0x0b,0x03,0x00,0x0c,0x00,0x05,0x00,0x26,0x02,0x00,0x00,0x00}
static const uint8_t sig[13]=SIG;
static void feed(const uint8_t *p, uint32_t n) { memcpy(in,p,n); in_count=n; }

static uint16_t length, offset; static uint32_t sequence;
void tud_task(void) { (void)frame; mounted=1; connected=0; in_count=0;
 if(iter==0) feed(sig,1); else if(iter<=13) feed(sig+iter-1,1);
 if(iter++>14) longjmp(escape,1);
}
bool tud_mounted(void) { return mounted; }
bool tud_cdc_connected(void) { return connected; }
uint32_t tud_cdc_read(void *dst,uint32_t cap) { uint32_t n=in_count<cap?in_count:cap; memcpy(dst,in,n); in_count=0; return n; }
uint32_t tud_cdc_write(void const *src,uint32_t n) { if(n>(uint32_t)write_cap)n=(uint32_t)write_cap; assert(out_n+n<sizeof out); memcpy(out+out_n,src,n); out_n+=n; out[out_n]=0; return n; }
void tud_cdc_write_flush(void) {}
void tud_cdc_write_clear(void) { clear_count++; }
#include "clock-ready.h"
#define main bootprobe_main
#include "probe_test.c"
#undef main
static void check_line_bound(void) { assert(length>0 && length<=sizeof line); }
int main(void) { clocks_ready(); (void)check_line_bound; int code=setjmp(escape); if(!code) bootprobe_main();
 assert(code==2 && reset_seen==1 && out_n==0); puts("PASS overlap/one-byte-signature/DTR-false"); return 0; }
