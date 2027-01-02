/* Standalone bare-metal ARM Cortex-R4 image for CYW43455 (800 KiB TCM SRAM).
 *
 * - The SDIO loader copies word 0 at 0x00198000 to 0x00000000 before releasing CR4, and
 *   `_start` copies the other exception vectors.
 * - The vectors branch to 0x00199C00..0x00199CC0, so EXC_TRAMP reserves that region.
 * - Initial main stack grows down from 0x0025E000 (well clear of telemetry at 0x0025F000).
 * - Dedicated exception stack grows down from 0x0025EF00.
 * - SRAM ends at 0x00244000, where the host stages the microcode. Once that is in the MAC, its
 *   memory is free for buffers that are first used after that. The stack keeps 19 KiB above a
 *   1 KiB MPU guard at 0x00259000.
 */
MEMORY
{
    VECTORS   (rx)  : ORIGIN = 0x00198000, LENGTH = 0x00000080
    SRAM_LOW  (rwx) : ORIGIN = 0x00198080, LENGTH = 0x00001B80
    EXC_TRAMP (rx)  : ORIGIN = 0x00199C00, LENGTH = 0x00000100
    SRAM      (rwx) : ORIGIN = 0x00199D00, LENGTH = 0x000AA300
    STAGE     (rw)  : ORIGIN = 0x00244000, LENGTH = 0x00015000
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

    /* DMA rings and frame buffers. Not cleared at start: their owners set them up. */
    .buffers (NOLOAD) : ALIGN(4096)
    {
        *(.buffers .buffers.*)
    } > SRAM

    /* The same, but only to be used once the microcode is in the MAC. */
    .late_buffers (NOLOAD) : ALIGN(4096)
    {
        *(.late_buffers .late_buffers.*)
    } > STAGE

    /DISCARD/ :
    {
        *(.ARM.exidx .ARM.exidx.*)
        *(.ARM.extab .ARM.extab.*)
    }
}
