# Review 4 (2026-12-06), critical: an entry symbol set to an absolute host
# address (here a fixed address in the static host) reached the loader's
# symbol file, and the host jumped to it. Every listed address must lie in
# the image, and code addresses must be verified bundle starts.
.intel_syntax noprefix
.text
.globl work, peek
.p2align 5
work:
	xor eax, eax
	jmp compart_gate
.p2align 5
	.set peek, 0x402160
