# Review 5, low: 66 REX.W 0F 38 F0 is #UD on real CPUs but was decoded as movbe.
.intel_syntax noprefix
.text
.p2align 5
f:
	.byte 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x04, 0x24
.p2align 5
