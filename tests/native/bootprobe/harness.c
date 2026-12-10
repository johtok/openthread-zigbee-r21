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
void samr21Usb_init(void) {
  assert((SYSCTRL->DFLLCTRL.reg & (1u << 1)) && "DFLL must run before USB init");
  init_count++;
}
void tusb_init(void) { init_count++; }
#define SIG {0xc0,0x0b,0x03,0x00,0x0c,0x00,0x05,0x00,0x26,0x02,0x00,0x00,0x00}
static const uint8_t sig[13]=SIG;
static void feed(const uint8_t *p, uint32_t n) { memcpy(in,p,n); in_count=n; }
void tud_task(void) {
  mounted=1; connected=1; frame=2040; in_count=0;
  if (iter>=20 && iter<50) frame=843;
  if (iter>=50 && iter<80) frame=992;
  if (iter>=80) connected=0;
  if (iter==81) connected=1;
  write_cap=(iter>=76 && iter<=80)?7:64;
  if (iter==80) feed(sig,5);
  if (iter==82) { const uint8_t junk[]={0xc0,0x0b,0x03,0x7f}; feed(junk,sizeof junk); }
  if (iter==83) feed(sig,5);
  if (iter==84) { mounted=0; in_count=0; }
  if (iter==85) feed(sig+5,8);
  if (iter==86) feed(sig,5);
  if (iter==87) feed(sig+5,8);
  if (iter==50) { assert(out_n>0); assert(strstr(out,"BOOT seq=00000000")!=NULL); assert(strstr(out,"BOOT seq=00000001")==NULL); check_line_bound(); }
  if (iter==72) assert(strstr(out,"BOOT seq=00000001")!=NULL);
  if (iter==75) connected=0;
  if (iter==76) { connected=1; frame=1200; }
  if (iter==80) { size_t nl=0; for(size_t j=0;j<out_n;j++) if(out[j]==10) nl++; assert(nl==5); }
  if (iter==82) assert(strstr(out,"\nBOOT seq=00000003")!=NULL);
  USB->DEVICE.FNUM.bit.FNUM=frame;
  if (iter++==88) longjmp(escape,1);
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
int main(void) {
 clocks_ready();
 dsu.DID.reg=0x1234abcd; pm.RCAUSE.reg=0x7f; wdt.CTRL.reg=1; wdt.CONFIG.reg=2; wdt.EWCTRL.reg=3; sysctrl.OSC8M.reg=0x11223344; sysctrl.DFLLCTRL.reg=0; gclk.GENCTRL.reg=0x55667788; gclk.CLKCTRL.reg=0x1234; pm.AHBMASK.reg=0x111; pm.APBBMASK.reg=0x222; gclk.STATUS.bit.SYNCBUSY=0;
 int code=setjmp(escape); if(code==0) bootprobe_main();
 assert(init_count==2); assert((nvic.ICER[0]&0xffffffffu)==0xffffffffu); assert(reset_seen==1); assert(code==2); assert(clear_count==3);
 assert(strstr(out,"BOOT seq=00000000 did=1234ABCD rcause=7F wdt_ctrl=01 wdt_config=02 wdt_ewctrl=03 osc8m=11223344 dfllctrl=00000000 gclk_genctrl=55667788 gclk_clkctrl=1234 ahbmask=00000111 apbbmask=00000222 boot_flag=5A clock_v=1 clock_path=dfll_usbcrm_g7_main_div2\n")!=NULL);
 assert(strstr(out,"BOOT seq=00000001")!=NULL); assert(strstr(out,"BOOT seq=00000002")!=NULL);
 printf("PASS actual-main-format-fields; partial-write; reconnect-clears-partial-line; wrapped-frame-threshold=1000; dtr-false-signature-split; mismatch; unmount-clear; reset=%d; clear=%d loops=%d\n",reset_seen,clear_count,iter);
 return 0;
}
