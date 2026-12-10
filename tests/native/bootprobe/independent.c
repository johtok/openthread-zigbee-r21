#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include "samr21.h"
#include "tusb.h"
static dsu_t d; static pm_t p; static wdt_t w; static sysctrl_t y; static gclk_t g;
static nvic_t n; static systick_t t; static scb_t c; static usb_t u;
dsu_t *DSU=&d; pm_t *PM=&p; wdt_t *WDT=&w; sysctrl_t *SYSCTRL=&y;
gclk_t *GCLK=&g; nvic_t *NVIC=&n; systick_t *SysTick=&t; scb_t *SCB=&c; usb_t *USB=&u;
static jmp_buf stop; static unsigned step, split, mode, resets, used, writes;
static bool mount_now; static uint8_t incoming[64]; static uint32_t incoming_n;
static uint8_t host_boot_flag_read(void) { return 0x5a; }
void host_system_reset(void) { resets++; longjmp(stop,2); }
void samr21Usb_init(void) {}
void tusb_init(void) {}
bool tud_mounted(void) { return mount_now; }
bool tud_cdc_connected(void) { return false; }
uint32_t tud_cdc_read(void *dst,uint32_t max) { assert(incoming_n<=max); memcpy(dst,incoming,incoming_n); return incoming_n; }
uint32_t tud_cdc_write(void const *src,uint32_t len) { (void)src; writes++; return len; }
void tud_cdc_write_flush(void) {}
void tud_cdc_write_clear(void) {}
#include "clock-ready.h"
#define main actual_main
#include "probe_test.c"
#undef main
void tud_task(void) {
 incoming_n=0; mount_now=true;
 if(mode==0) { /* every possible two-read partition */
  if(step==0) { memcpy(incoming,reset_signature,split); incoming_n=split; }
  if(step==1) { memcpy(incoming,reset_signature+split,13-split); incoming_n=13-split; }
 } else if(mode==1) { /* unmount invalidates a previous prefix */
  if(step==0) { memcpy(incoming,reset_signature,split); incoming_n=split; }
  if(step==1) mount_now=false;
  if(step==2) { memcpy(incoming,reset_signature+split,13-split); incoming_n=13-split; }
 } else if(mode==2) { /* corrupted byte must never reset */
  if(step==0) { memcpy(incoming,reset_signature,13); incoming[split]^=0xff; incoming_n=13; }
 } else { /* 64-byte read containing junk then full signature */
  if(step==0) { memset(incoming,0x55,64); memcpy(incoming+51,reset_signature,13); incoming_n=64; }
 }
 if(step++==4) longjmp(stop,1);
}
static void clear_state(void) {
 memset(&snapshot,0,sizeof snapshot); length=offset=0; sequence=0; reset_match=0;
 memset(&w,0,sizeof w); step=resets=writes=0; incoming_n=0;
}
static void scenario(unsigned m,unsigned s,int expected) {
 clear_state(); clocks_ready(); mode=m; split=s; int code=setjmp(stop); if(!code) actual_main();
 assert(code==expected); assert(resets==(expected==2?1u:0u)); assert(writes==0); used++;
}
int main(void) {
 for(unsigned i=1;i<13;i++) { scenario(0,i,2); scenario(1,i,1); }
 for(unsigned i=0;i<13;i++) scenario(2,i,1);
 scenario(3,0,2);
 clear_state(); sequence=0xffffffffu; make_line(); assert(sequence==0); assert(length<sizeof line);
 assert(memcmp(line,"\nBOOT seq=FFFFFFFF",18)==0); make_line(); assert(sequence==1);
 assert(memcmp(line,"\nBOOT seq=00000000",18)==0); used++;
 snapshot.wdt_ctrl=WDT_CTRL_ENABLE;
 w.CLEAR.reg=0; w.STATUS.bit.SYNCBUSY=1; bootprobe_watchdog_service(); assert(w.CLEAR.reg==0);
 w.STATUS.bit.SYNCBUSY=0; bootprobe_watchdog_service(); assert(w.CLEAR.reg==0xa5); used++;
 printf("PASS %u independent cases: 12 reset partitions,12 unmount discards,13 corruptions,64-byte input,sequence wrap,watchdog sync\n",used);
 return 0;
}
