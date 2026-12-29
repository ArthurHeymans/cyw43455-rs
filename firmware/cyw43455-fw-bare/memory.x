/* Standalone bare-metal ARM Cortex-R4 image for CYW43455 (800 KiB TCM SRAM).
 * Vectors sit at RAM base 0x00198000; first word (Thumb-2 b.w 0x00198080) is
 * also copied to 0x00000000 by the SDIO loader before releasing CR4 reset.
 * Telemetry lives at 0x0025F000; initial stack grows down from 0x00260000.
 */
MEMORY
{
    VECTORS (rx)  : ORIGIN = 0x00198000, LENGTH = 0x00000080
    SRAM    (rwx) : ORIGIN = 0x00198080, LENGTH = 0x00066F80
}

ENTRY(_start)

SECTIONS
{
    .vectors : ALIGN(4)
    {
        KEEP(*(.vectors))
    } > VECTORS

    .text : ALIGN(4)
    {
        KEEP(*(.text.start))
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
