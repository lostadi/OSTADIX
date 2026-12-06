# Review 2 blocker 3: bytes after __compart_text_end up to the page end were
# executable but never decoded. Code must now fill its page with int3; this
# image forces non-int3 bytes after the last bundle.
.intel_syntax noprefix
.text
.p2align 5
f:
	nop
.p2align 5
	.section .text.tail, "ax"
	.fill 4064, 1, 0
