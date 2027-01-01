# Native x86-64 Linux test carrier. No libc, loader, TLS runtime or host thread.
.section .note.gnu.property,"a",@note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long 0xc0000002,4,3,0
.section .note.GNU-stack,"",@progbits
.section .rodata
.p2align 3
grid: .incbin "grid.bin"
limit:
.data
.p2align 12
arena: .zero 5120
.set tcb,arena+256
.set slot,tcb+760
.set guard,tcb+48
.set target,arena+4096
.set args,arena+4352+32
.bss
.p2align 3
fsbase: .quad 0
cursor: .quad 0
saved_stack: .quad 0
result:
serial: .quad 0
count: .quad 0
events: .zero 256
snapshot: .zero 5120
end_result:
.text
.macro checkdf
    pushfq
    popq %rax
    testl $0x400,%eax
    jne failed
.endm
.macro getfs
    movl $158,%eax
    movl $0x1003,%edi
    leaq fsbase(%rip),%rsi
    syscall
    testq %rax,%rax
    jne failed
.endm
.globl _start
.type _start,@function
_start:
    endbr64
    getfs
    cmpq $0,fsbase(%rip)
    jne failed
    movl $158,%eax
    movl $0x1002,%edi
    leaq tcb(%rip),%rsi
    syscall
    testq %rax,%rax
    jne failed
    getfs
    leaq tcb(%rip),%rdi
    cmpq %rdi,fsbase(%rip)
    jne failed
    leaq grid(%rip),%r12
    movq %rsp,saved_stack(%rip)
.Lnext:
    movq %r12,cursor(%rip)
    cld
    leaq 8(%r12),%rsi
    leaq arena(%rip),%rdi
    movl $640,%ecx
    rep movsq
    leaq count(%rip),%rdi
    movl $33,%ecx
    xorl %eax,%eax
    rep stosq
    movabsq $0xbb22a1045a03901b,%rbx
    leaq 1(%rbx),%rbp
    leaq 2(%rbx),%r13
    leaq 3(%rbx),%r14
    leaq 4(%rbx),%r15
    leaq target(%rip),%rdi
    movq (%r12),%rsi
    testb $1,serial(%rip)
    jnz .Lpublic
    call __GI___pthread_cleanup_upto
    jmp .Lreturned
.Lpublic:
    call __pthread_cleanup_upto
.Lreturned:
    checkdf
    movabsq $0xbb22a1045a03901b,%r11
    cmpq %r11,%rbx
    jne failed
    incq %r11
    cmpq %r11,%rbp
    jne failed
    incq %r11
    cmpq %r11,%r13
    jne failed
    incq %r11
    cmpq %r11,%r14
    jne failed
    incq %r11
    cmpq %r11,%r15
    jne failed
    cmpq cursor(%rip),%r12
    jne failed
    cmpq saved_stack(%rip),%rsp
    jne failed
    leaq arena(%rip),%rsi
    leaq snapshot(%rip),%rdi
    movl $640,%ecx
    cld
    rep movsq
    leaq result(%rip),%rsi
    movl $end_result-result,%edx
.Lwrite:
    movl $1,%eax
    movl $1,%edi
    syscall
    testq %rax,%rax
    jle failed
    addq %rax,%rsi
    subq %rax,%rdx
    jne .Lwrite
    incq serial(%rip)
    addq $5128,%r12
    leaq limit(%rip),%rcx
    cmpq %rcx,%r12
    jb .Lnext
    jne failed
    xorl %edi,%edi
    jmp .Lexit
failed:
    movl $61,%edi
.Lexit:
    movl $60,%eax
    syscall
    ud2
.size _start,.-_start

# Two genuine tracked callback entries, both confined to this private image.
.section .callbacks,"ax",@progbits
.p2align 5
.globl callback_a
.type callback_a,@function
callback_a:
    endbr64
    leaq callback_a(%rip),%r10
    jmp .Lrecord
.size callback_a,.-callback_a
.p2align 5
.globl callback_b
.type callback_b,@function
callback_b:
    endbr64
    leaq callback_b(%rip),%r10
.Lrecord:
    checkdf
    leaq args(%rip),%rax
    movq %rdi,%rsi
    subq %rax,%rsi
    cmpq $384,%rsi
    ja failed
    testb $127,%sil
    jne failed
    movq count(%rip),%rax
    cmpq $4,%rax
    jae failed
    incq count(%rip)
    shlq $6,%rax
    leaq events(%rip),%rsi
    addq %rax,%rsi
    movq %r10,(%rsi)
    movq %rdi,8(%rsi)
    movq -8(%rdi),%rax
    movq %rax,16(%rsi)
    movq guard(%rip),%rax
    movq %rax,24(%rsi)
    movq target+48(%rip),%rax
    movq %rax,32(%rsi)
    movq slot(%rip),%rax
    movq %rax,40(%rsi)
    movq %rsp,%rax
    andl $15,%eax
    movq %rax,48(%rsi)
    leaq callback_return(%rip),%rax
    cmpq %rax,(%rsp)
    jne failed
    movq $1,56(%rsi)
.if ACTIVE
    movq (%rdi),%rax
    testb $1,%al
    jz 1f
    movq 8(%rdi),%rcx
    movq %rcx,-8(%rdi)
1:  testb $2,%al
    jz 2f
    movq 16(%rdi),%rcx
    movq %rcx,guard(%rip)
2:  testb $4,%al
    jz 3f
    movq 24(%rdi),%rcx
    movq %rcx,target+48(%rip)
3:  testb $8,%al
    jz 4f
    movq 32(%rdi),%rcx
    movq %rcx,slot(%rip)
4:  testb $16,%al
    jz 5f
    leaq callback_a(%rip),%rcx
    movq %rcx,arena+4352+128(%rip)
5:
.endif
    movabsq $0x1dad2eef3bbc48ff,%rax
    movq %rax,%rdi
    movq %rax,%rsi
    movq %rax,%rcx
    movq %rax,%rdx
    movq %rax,%r8
    movq %rax,%r9
    movq %rax,%r10
    movq %rax,%r11
    ret
.size callback_b,.-callback_b

# The two original objects carry an unreferenced hidden undefined symbol.
# ld.bfd requires it to resolve. This tripwire must never be executed.
.text
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local:
    endbr64
    ud2
.size __stack_chk_fail_local,.-__stack_chk_fail_local
