# Review 3, low: 66 0F AE F0 is tpause (WAITPKG), not mfence.
.intel_syntax noprefix
.text
.p2align 5
f:
	.byte 0x66, 0x0f, 0xae, 0xf0
.p2align 5
