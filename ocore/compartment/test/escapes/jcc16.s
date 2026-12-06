# Found by decoder_fuzz (2026-12-06): a 66 prefix on a conditional jump
# makes it a 16-bit jump on AMD, which truncates the target, but Intel
# ignores the prefix. objdump and the CPU can disagree on where it lands.
.intel_syntax noprefix
.text
.p2align 5
f:
	.byte 0x66, 0x0f, 0x84, 0x00, 0x00
	nop
.p2align 5
