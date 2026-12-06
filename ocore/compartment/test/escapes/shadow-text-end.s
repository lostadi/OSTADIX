# Review 3, critical: a local symbol shadowing the linker's
# __compart_text_end was read first by the loaders (nm order), which then
# mapped unverified .rodata executable. Ambiguous names are now refused.
.intel_syntax noprefix
.text
.p2align 5
f:
	nop
.p2align 5
	.set __compart_text_end, 0x200000012000
