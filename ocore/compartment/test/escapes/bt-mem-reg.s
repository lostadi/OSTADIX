# Review 3 (2026-12-06), critical: bt/bts/btr/btc on memory with a register
# bit offset access [ea + (reg >> 3)], up to 2^60 bytes away. Shown reading
# and writing host memory and running host code against test/host.c.
.intel_syntax noprefix
.text
.p2align 5
f:
	bts DWORD PTR [r15+r14], eax
.p2align 5
