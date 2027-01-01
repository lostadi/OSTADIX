/* Assemble the original SysV parameter without a C long double conversion.
 * rdi points to two 16-byte slots, rsi to aligned observations and rdx to
 * the initial FXSAVE image. The incoming x87 stack is empty. Preserve the
 * host environment separately from the experiment at offset 1600. */
.text
.macro observer label,target
.globl \label
.type \label,@function
\label:
    pushq %rbx
    subq $32,%rsp
    movq %rsi,%rbx
    fxsave64 1600(%rbx)
    movq 0(%rdi), %r8
    movq 8(%rdi), %r9
    movq 16(%rdi),%r10
    movq 24(%rdi),%r11
    movq %r8,0(%rsp)
    movq %r9,8(%rsp)
    movq %r10,16(%rsp)
    movq %r11,24(%rsp)
    fxrstor64 (%rdx)
    fxsave64 0(%rbx)
    call \target
    /* Read ST(0) before popping it, including the quiet bit and payload. */
    fxsave64 512(%rbx)
    fstpt 1024(%rbx)
    fxsave64 1056(%rbx)
    movq 0(%rsp),%r8
    movq 8(%rsp),%r9
    movq 16(%rsp),%r10
    movq 24(%rsp),%r11
    movq %r8,1568(%rbx)
    movq %r9,1576(%rbx)
    movq %r10,1584(%rbx)
    movq %r11,1592(%rbx)
    fxrstor64 1600(%rbx)
    addq $32,%rsp
    popq %rbx
    ret
.size \label,.-\label
.endm
observer observe_real,creall
observer observe_imag,cimagl
.section .note.GNU-stack,"",@progbits
