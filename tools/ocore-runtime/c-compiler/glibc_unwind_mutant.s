.section .note.gnu.property,"a",@note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long 0xc0000002,4,3,0
.section .note.GNU-stack,"",@progbits
.text
.globl _longjmp_unwind
.type _longjmp_unwind,@function
_longjmp_unwind:
    endbr64
    pushq %rbp
    movq %rsp,%rbp
.ifdef ARG
    movq %rsp,%rsi
    addq $8,%rdi
.else
    .ifdef VALUE
    movslq %esi,%rsi
    leaq -16(%rsp,%rsi),%rsi
    .else
    movq %rsp,%rsi
    .endif
.endif
.ifdef DEPTH
    subq $16,%rsi
.endif
.ifdef MASK
    xorb $1,72(%rdi)
.endif
.ifdef FLAG
    xorl $1,64(%rdi)
.endif
.ifdef ORDINARY
    call __GI___pthread_cleanup_upto
mutant_resume:
    popq %rbp
    ret
.else
    popq %rbp
    .ifdef FRAME
    addq $8,%rbp
    .endif
    .ifdef MISSING
    ret
    .else
    jmp __GI___pthread_cleanup_upto
    .endif
.endif
.size _longjmp_unwind,.-_longjmp_unwind
