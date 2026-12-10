/* Linker script for Dresden Elektronik ConBee II (ATSAMR21E18A) with GCF bootloader offset.
 * Preserves exact region boundaries from samr21e18a_flash_gcf_offset.ld:
 *   0x00000000..0x00004FFF : Vendor bootloader (20 KB, untouched)
 *   0x00005000..0x000050FF : Vector table (256 B)
 *   0x00005100..0x000090FF : Preserved stock Zigbee PDS (16 KB, untouched)
 *   0x00009100..0x000091FF : Reserved CRC page (256 B, untouched)
 *   0x00009200..0x0003EEFF : Application Flash ROM (215.25 KB)
 *   0x0003EF00..0x0003FCFF : Wear-leveled Zigbee NV storage (14 x 256 B rows = 3.5 KB)
 *   0x0003FD00..0x0003FFFF : Reserved NVMEM (768 B, untouched)
 *   0x20000000..0x20007FFF : SRAM (32 KB)
 */

MEMORY
{
  VEC_ROM        (rx)  : ORIGIN = 0x00005000, LENGTH = 0x00000100
  RESERVED_PDS   (r)   : ORIGIN = 0x00005100, LENGTH = 0x00004000
  RESERVED_CRC   (r)   : ORIGIN = 0x00009100, LENGTH = 0x00000100
  ROM            (rx)  : ORIGIN = 0x00009200, LENGTH = 0x00035D00
  NVMEM          (r)   : ORIGIN = 0x0003EF00, LENGTH = 0x00000E00
  RESERVED_NVMEM (r)   : ORIGIN = 0x0003FD00, LENGTH = 0x00000300
  RAM            (rwx) : ORIGIN = 0x20000000, LENGTH = 0x00008000
}

ENTRY(Reset);
EXTERN(__RESET_VECTOR);
EXTERN(__EXCEPTIONS);
EXTERN(__INTERRUPTS);
EXTERN(DefaultHandler);
EXTERN(HardFaultTrampoline);
EXTERN(HardFault);

PROVIDE(NonMaskableInt = DefaultHandler);
PROVIDE(HardFault = HardFault_);
PROVIDE(SVCall = DefaultHandler);
PROVIDE(PendSV = DefaultHandler);
PROVIDE(SysTick = DefaultHandler);
PROVIDE(DefaultHandler = DefaultHandler_);

PROVIDE(PM = DefaultHandler);
PROVIDE(SYSCTRL = DefaultHandler);
PROVIDE(WDT = DefaultHandler);
PROVIDE(RTC = DefaultHandler);
PROVIDE(EIC = DefaultHandler);
PROVIDE(NVMCTRL = DefaultHandler);
PROVIDE(DMAC = DefaultHandler);
PROVIDE(USB = DefaultHandler);
PROVIDE(EVSYS = DefaultHandler);
PROVIDE(SERCOM0 = DefaultHandler);
PROVIDE(SERCOM1 = DefaultHandler);
PROVIDE(SERCOM2 = DefaultHandler);
PROVIDE(SERCOM3 = DefaultHandler);
PROVIDE(SERCOM4 = DefaultHandler);
PROVIDE(SERCOM5 = DefaultHandler);
PROVIDE(TCC0 = DefaultHandler);
PROVIDE(TCC1 = DefaultHandler);
PROVIDE(TCC2 = DefaultHandler);
PROVIDE(TC3 = DefaultHandler);
PROVIDE(TC4 = DefaultHandler);
PROVIDE(TC5 = DefaultHandler);
PROVIDE(ADC = DefaultHandler);
PROVIDE(AC = DefaultHandler);
PROVIDE(PTC = DefaultHandler);

/* Bootloader v2.07 validates 0x20000000 < SP < 0x20008000 (strict upper bound) and 8-byte aligned */
_stack_start = ORIGIN(RAM) + LENGTH(RAM) - 8;

SECTIONS
{
  .vector_table ORIGIN(VEC_ROM) : ALIGN(4)
  {
    __vector_table = .;
    LONG(_stack_start);
    KEEP(*(.vector_table.reset_vector));
    KEEP(*(.vector_table.exceptions));
    KEEP(*(.vector_table.interrupts));
  } > VEC_ROM

  .text ORIGIN(ROM) : ALIGN(4)
  {
    __stext = .;
    *(.Reset);
    *(.text .text.*);
    *(.HardFaultTrampoline);
    *(.HardFault.*);
    . = ALIGN(4);
    __etext = .;
  } > ROM

  .rodata : ALIGN(4)
  {
    __srodata = .;
    *(.rodata .rodata.*);
    . = ALIGN(4);
    __erodata = .;
  } > ROM

  .data : ALIGN(4)
  {
    . = ALIGN(4);
    __sdata = .;
    *(.data .data.*);
    . = ALIGN(4);
    __edata = .;
  } > RAM AT > ROM

  __sidata = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(4)
  {
    . = ALIGN(4);
    __sbss = .;
    *(.bss .bss.*);
    *(COMMON);
    . = ALIGN(4);
    __ebss = .;
  } > RAM

  .uninit (NOLOAD) : ALIGN(4)
  {
    . = ALIGN(4);
    __suninit = .;
    *(.uninit .uninit.*);
    . = ALIGN(4);
    __euninit = .;
  } > RAM

  __sheap = __euninit;
  _end = __euninit;

  /DISCARD/ :
  {
    *(.ARM.exidx);
    *(.ARM.exidx.*);
    *(.ARM.extab.*);
  }
}

ASSERT(ORIGIN(VEC_ROM) == 0x00005000, "Vector table must start at ConBee II GCF offset 0x5000");
ASSERT(SIZEOF(.vector_table) <= 0x100, "Vector table exceeds 256 bytes");
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= 0x0003EF00, "Application overflows ConBee II ROM into NVMEM");
ASSERT(__euninit <= 0x20007000, "Static RAM (.data + .bss + .uninit) leaves less than 4 KB for RTIC single stack");
