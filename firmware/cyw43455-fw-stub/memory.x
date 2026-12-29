/* Link into the BCM43455C0 7.45.265 reclaimed init window:
 * HNDRTE_RECLAIM_0_END (0x22CAD4) - PATCHSIZE (0x4000) = 0x228AD4.
 */
MEMORY
{
    PATCH (rwx) : ORIGIN = 0x00228AD4, LENGTH = 0x00004000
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
