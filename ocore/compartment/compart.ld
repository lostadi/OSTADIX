/* Flat compartment image, linked at COMPART_BASE + 0x10000 (pass --defsym). */
SECTIONS
{
  . = COMPART_BASE + 0x10000;
  __compart_image_start = .;
  .text : {
    __compart_text_start = .;
    KEEP(*(.compart_gate))
    *(.text .text.*)
    . = ALIGN(32);
    __compart_text_end = .;
  } =0xcccccccc
  . = ALIGN(4096);
  .rodata : { *(.rodata .rodata.*) }
  /* Kernel tables whose __start_/__stop_ symbols the code uses. */
  __ex_table : { *(__ex_table) }
  __param : { *(__param) }
  __modver : { *(__modver) }
  __ksymtab : { *(__ksymtab) }
  __ksymtab_gpl : { *(__ksymtab_gpl) }
  __kcrctab : { *(__kcrctab) }
  __kcrctab_gpl : { *(__kcrctab_gpl) }
  .pci_fixup : { *(.pci_fixup) }
  .notes : { *(.notes) }
  . = ALIGN(4096);
  __compart_data_start = .;
  .data : { *(.data .data.* .init.data) }
  .bss : { *(.bss .bss.* COMMON) }
  . = ALIGN(4096);
  __compart_image_end = .;
  /DISCARD/ : { *(.note.*) *(.eh_frame*) *(.comment) *(.gnu*) *(.rela*) }
}
