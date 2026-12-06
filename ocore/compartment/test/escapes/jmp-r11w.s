# Review 2 nit: a 16-bit indirect jump (target truncated on AMD).
.intel_syntax noprefix
.text
.p2align 5
f:
	and r14d, -32
	lea r11, [r15+r14]
	.byte 0x66, 0x41, 0xff, 0xe3
.p2align 5
