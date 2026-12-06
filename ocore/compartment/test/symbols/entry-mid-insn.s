# Review 3, critical: the loaders entered at image symbols nobody checked.
# `peek` and `call_ptr` point into the immediate of a verified movabs, whose
# bytes decode as mov rax,[rdi] and jmp rdi. The image itself is safe to run
# from bundle starts, so it passes, but neither symbol may reach the loader.
.intel_syntax noprefix
.text
.globl work, peek, call_ptr
.p2align 5
work:
	xor eax, eax
	jmp compart_gate
.p2align 5
hid1:
	movabs rax, 0xcccccc03eb078b48
	jmp compart_gate
.p2align 5
hid2:
	movabs rax, 0xcccccccccccce7ff
.p2align 5
	.set peek, hid1 + 2
	.set call_ptr, hid2 + 2
