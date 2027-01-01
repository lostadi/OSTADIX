# Linux x86-64 SysV. Static, freestanding observer. All control transfers
# are balanced. No unwind, cleanup, mask change or actual longjmp.
.section .note.gnu.property,"a",@note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long 0xc0000002,4,3,0
.section .note.GNU-stack,"",@progbits
.section .rodata
.p2align 3
grid:
.incbin "cases.bin"
end_grid:

.section .bss
.p2align 4
orig: .quad 0
base: .quad 0
record:
serial: .quad 0
visits: .quad 0
sp_arg: .quad 0
entrysp: .quad 0
frame: .quad 0
return_pc: .quad 0
first: .quad 0
sp_after: .quad 0
bp_after: .quad 0
during_nv: .zero 40
after_nv: .zero 40
during_env: .zero 200
after_env: .zero 200
end_record:

.macro saved dst
    movq %rbx, \dst(%rip)
    movq %r12, \dst+8(%rip)
    movq %r13, \dst+16(%rip)
    movq %r14, \dst+24(%rip)
    movq %r15, \dst+32(%rip)
.endm
.macro copy_env dst
    movq base(%rip), %rsi
    addq $24, %rsi
    leaq \dst(%rip),%rdi
    movl $25,%ecx
    cld
    rep movsq
.endm

.text
.globl _start
.type _start,@function
_start:
    endbr64
    movq %rsp, orig(%rip)
.Lnext:
    movq orig(%rip),%rsp
    imulq $216,serial(%rip),%rax
    leaq grid(%rip),%rdx
    addq %rdx,%rax
    leaq end_grid(%rip),%rcx
    cmpq %rcx,%rax
    je .Ldone
    subq 0(%rax),%rsp
    leaq -8(%rsp),%r8
    movq %r8,base(%rip)
    leaq 16(%rsp),%rdi
    leaq 16(%rax),%rsi
    movl $25,%ecx
    cld
    rep movsq
    movq $0,visits(%rip)
    movabsq $0x15263748596a7b8c,%rbx
    movabsq $0x123456789abcdef0,%r12
    movabsq $0x7766554433221100,%r13
    movabsq $0x33221100ffeeddcc,%r14
    movabsq $0x7f1f2f3f4f5f6f7f,%r15
    leaq 240(%rsp),%rbp
    movq $0,(%rbp)
    movq $0,8(%rbp)
    movq 8(%rax),%rsi
    leaq 16(%rsp),%rdi
    call _longjmp_unwind
observer_resume:
    movq %rsp,%rax
    subq base(%rip),%rax
    movq %rax,sp_after(%rip)
    movq %rbp,%rax
    subq base(%rip),%rax
    movq %rax,bp_after(%rip)
    saved after_nv
    copy_env after_env
    movl $1,%eax
    movl $1,%edi
    leaq record(%rip),%rsi
    movl $end_record-record,%edx
    syscall
    cmpq $end_record-record,%rax
    jne .Lerror
    incq serial(%rip)
    jmp .Lnext
.Ldone:
    xorl %edi,%edi
    jmp .Lexit
.Lerror:
    movl $42,%edi
.Lexit:
    movl $60,%eax
    syscall
    ud2
.size _start,.-_start

.globl __GI___pthread_cleanup_upto
.hidden __GI___pthread_cleanup_upto
.type __GI___pthread_cleanup_upto,@function
__GI___pthread_cleanup_upto:
    endbr64
    incq visits(%rip)
    movq base(%rip),%r8
    subq %r8,%rsi
    movq %rsi,sp_arg(%rip)
    movq %rsp,%rax
    subq %r8,%rax
    movq %rax,entrysp(%rip)
    movq %rbp,%rax
    subq %r8,%rax
    movq %rax,frame(%rip)
    leaq observer_resume(%rip),%rdx
    movq 0(%rsp),%rax
    subq %rdx,%rax
    movq %rax,return_pc(%rip)
    subq %r8,%rdi
    movq %rdi,first(%rip)
    saved during_nv
    copy_env during_env
    # Invalidate caller-saved inputs before returning to detect reuse.
    movabsq $0x2132648754abc111,%rdi
    movq %rdi,%rsi
    movq %rdi,%rax
    movq %rdi,%rcx
    movq %rdi,%rdx
    movq %rdi,%r8
    movq %rdi,%r9
    movq %rdi,%r10
    movq %rdi,%r11
    ret
.size __GI___pthread_cleanup_upto,.-__GI___pthread_cleanup_upto

# Symbol-hacks header declares this hidden name even with no relocation.
# A tripwire ensures any unexpected invocation remains an explicit failure.
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local:
    endbr64
    ud2
.size __stack_chk_fail_local,.-__stack_chk_fail_local
