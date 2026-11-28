/* Flat linker script for position-independent in-game cave stub at offset 0x0 */
SECTIONS
{
    . = 0x0;
    .cave 0x0 : {
        KEEP(*(.cave.header))
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.bss*)
        *(.data*)
        *(.dynamic*)
        *(.dynsym*)
        *(.dynstr*)
        *(.hash*)
        *(.gnu.hash*)
    }
}
