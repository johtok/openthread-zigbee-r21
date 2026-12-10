#ifndef TUSB_H
#define TUSB_H
#include <stdbool.h>
#include <stdint.h>
void tusb_init(void); void tud_task(void); bool tud_mounted(void); bool tud_cdc_connected(void);
uint32_t tud_cdc_read(void *buffer, uint32_t bufsize); uint32_t tud_cdc_write(void const *buffer, uint32_t size); void tud_cdc_write_flush(void); void tud_cdc_write_clear(void);
#endif
