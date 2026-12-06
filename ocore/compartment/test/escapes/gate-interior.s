# Review 2026-12-06 B1: jump into a gate bundle past its movabs, so the
# loader-written `jmp r11` runs with a compartment-chosen r11.
.intel_syntax noprefix
.text
.p2align 5
f:
	mov r11, rdi
	jmp compart_gate_write+10
.p2align 5
