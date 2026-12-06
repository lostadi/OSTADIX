OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS {
    . = 0x80200000;
    __rv_text_start = .;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    . = ALIGN(4096);
    __rv_text_end = .;
    .rodata (READONLY) : { *(.rodata .rodata.* .srodata .srodata.* .notes) }
    . = ALIGN(4096);
    __rv_data_start = .;
    .data : {
        __global_pointer$ = . + 0x800;
        *(.data .data.* .init.data __param .sdata .sdata.* .got .got.*)
    }
    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*) *(COMMON)
        . = ALIGN(16);
        rv_kernel_stack_bottom = .;
        . += 0x40000;
        rv_kernel_stack_top = .;
        rv_trap_stack_bottom = .;
        . += 0x40000;
        rv_trap_stack_top = .;
        __bss_end = .;
    }
    /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
ASSERT(__bss_end < 0x8fe00000, "supervisor image overlaps firmware DTB")
