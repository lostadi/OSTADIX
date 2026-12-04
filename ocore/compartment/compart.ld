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
  . = ALIGN(4096);
  __compart_data_start = .;
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.* COMMON) }
  . = ALIGN(4096);
  __compart_image_end = .;
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.comment) *(.gnu*) *(.rela*) }
}
