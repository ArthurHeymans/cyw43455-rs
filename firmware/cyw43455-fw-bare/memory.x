/* Standalone bare-metal ARM Cortex-R4 image for CYW43455 (800 KiB TCM SRAM).
 *
 * - Word 0 at 0x00198000 is copied to 0x00000000 by the SDIO loader before releasing CR4.
 * - Mask ROM vectors 0x04..0x1C branch to fixed RAM offsets 0x00199C00..0x00199CC0,
 *   so EXC_TRAMP reserves that region with real Thumb-2 trampolines.
 * - Initial main stack grows down from 0x0025E000 (well clear of telemetry at 0x0025F000).
 * - Dedicated exception stack grows down from 0x0025EF00.
 */
MEMORY
{
    VECTORS   (rx)  : ORIGIN = 0x00198000, LENGTH = 0x00000080
    SRAM_LOW  (rwx) : ORIGIN = 0x00198080, LENGTH = 0x00001B80
    EXC_TRAMP (rx)  : ORIGIN = 0x00199C00, LENGTH = 0x00000100
    SRAM      (rwx) : ORIGIN = 0x00199D00, LENGTH = 0x00064300
}

ENTRY(_start)

SECTIONS
{
    .vectors : ALIGN(4)
    {
        KEEP(*(.vectors))
    } > VECTORS

    .text.low : ALIGN(4)
    {
        KEEP(*(.text.start))
    } > SRAM_LOW

    .exc_tramp : ALIGN(4)
    {
        KEEP(*(.exc_tramp))
    } > EXC_TRAMP

    .text : ALIGN(4)
    {
        *(.text .text.*)
    } > SRAM

    .rodata : ALIGN(4)
    {
        *(.rodata .rodata.*)
    } > SRAM

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data .data.*)
        _edata = .;
    } > SRAM

    .bss (NOLOAD) : ALIGN(4)
    {
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        _ebss = .;
    } > SRAM

    /DISCARD/ :
    {
        *(.ARM.exidx .ARM.exidx.*)
        *(.ARM.extab .ARM.extab.*)
    }
}
