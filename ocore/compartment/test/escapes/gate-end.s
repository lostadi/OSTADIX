# Review 5 (2026-12-06), critical: with gate-end.ld as a link input, shown running host code under both loaders.
# The compartment's own code; the escape needs the link input gate-end.ld too.
.intel_syntax noprefix
.text
.p2align 5
.globl work, peek, poke, fill, smash_return, call_ptr
work:
peek:
poke:
fill:
smash_return:
	xor eax, eax
	jmp compart_gate
.p2align 5
call_ptr:                     # rdi = host address to run
	mov r11, rdi

	jmp compart_gate+10       # verified as int3; after loading it is the gate's jmp r11
.p2align 5
