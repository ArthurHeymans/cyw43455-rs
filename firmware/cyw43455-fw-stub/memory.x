/* Conflict-free static window past the 7.45.265 firmware tail (0x22CC1D)
 * and reclaim section "boot-patch" [0x21F060, 0x22CAD4).
 * Requires bumping HEAP_START_LITERAL (0x2029EC) to 0x00231000.
 */
MEMORY
{
    PATCH (rwx) : ORIGIN = 0x0022D000, LENGTH = 0x00004000
}

ENTRY(cyw43455_rs_init)

SECTIONS
{
    .text : ALIGN(4)
    {
        KEEP(*(.text.cyw43455_rs_init))
        *(.text .text.*)
    } > PATCH

    .rodata : ALIGN(4)
    {
        *(.rodata .rodata.*)
    } > PATCH

    .data : ALIGN(4)
    {
        *(.data .data.*)
    } > PATCH

    .bss (NOLOAD) : ALIGN(4)
    {
        *(.bss .bss.*)
        *(COMMON)
    } > PATCH

    /DISCARD/ :
    {
        *(.ARM.exidx .ARM.exidx.*)
        *(.ARM.extab .ARM.extab.*)
    }
}
