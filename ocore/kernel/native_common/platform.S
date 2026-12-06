// shared x86_64 platform primitives for the native kernel probes.
// native_posix_files, native_tls, native_idle and native_linux_exit used to
// carry private copies of these routines; keeping one copy means a fix cannot
// land in only some of the probes.
//
// the tier is chosen by the verify.O that assembles this file, and tiers are
// cumulative so each probe links only what it uses:
//   1 posix  native_posix_files
//   2 tls    native_tls
//   3 idle   native_idle, native_linux_exit, native_original_process
// the idle tier calls into the scheduler and owns a bss word, so a probe
// without the personality scheduler must not select it.
//
// symbol names and instruction bytes are unchanged from the per-probe copies.

#ifndef OCORE_PLATFORM_TIER
#error "OCORE_PLATFORM_TIER must be 1 (posix), 2 (tls) or 3 (idle)"
#endif
#if OCORE_PLATFORM_TIER < 1 || OCORE_PLATFORM_TIER > 3
#error "OCORE_PLATFORM_TIER must be 1 (posix), 2 (tls) or 3 (idle)"
#endif

.text

// ##### tier 1: posix #####
.global posix_probe_flush
.type posix_probe_flush,@function
posix_probe_flush:
    mov %rdi,%cr3
    ret
.global posix_probe_flags
.type posix_probe_flags,@function
posix_probe_flags:
    pushfq
    pop %rax
    ret

#if OCORE_PLATFORM_TIER >= 2
// ##### tier 2: tls #####
.global tls_probe_cpu_fs_base
.type tls_probe_cpu_fs_base,@function
tls_probe_cpu_fs_base:
    mov $0xc0000100,%ecx
    rdmsr
    shl $32,%rdx
    or %rdx,%rax
    ret
.global tls_probe_cpu_fs_selector
.type tls_probe_cpu_fs_selector,@function
tls_probe_cpu_fs_selector:
    xor %eax,%eax
    mov %fs,%ax
    ret
#endif

#if OCORE_PLATFORM_TIER >= 3
// ##### tier 3: idle #####
.global idle_probe_gs_base
.type idle_probe_gs_base,@function
idle_probe_gs_base:
    mov $0xc0000101,%ecx
    rdmsr
    shl $32,%rdx
    or %rdx,%rax
    ret
.global idle_probe_kernel_gs_base
.type idle_probe_kernel_gs_base,@function
idle_probe_kernel_gs_base:
    mov $0xc0000102,%ecx
    rdmsr
    shl $32,%rdx
    or %rdx,%rax
    ret
.global idle_probe_stack_pointer
.type idle_probe_stack_pointer,@function
idle_probe_stack_pointer:
    lea 8(%rsp),%rax
    ret
.global idle_probe_set_gs
.type idle_probe_set_gs,@function
idle_probe_set_gs:
    mov %rdi,%rax
    mov %rdi,%rdx
    shr $32,%rdx
    mov $0xc0000101,%ecx
    wrmsr
    ret
.global idle_probe_set_fs
.type idle_probe_set_fs,@function
idle_probe_set_fs:
    mov %rdi,%rax
    mov %rdi,%rdx
    shr $32,%rdx
    mov $0xc0000100,%ecx
    wrmsr
    ret
.global idle_probe_bad_stack_enable
.type idle_probe_bad_stack_enable,@function
idle_probe_bad_stack_enable:
    mov %rsp,%rax
    mov %rdi,%rsp
    and $-16,%rsp
    push %rax
    sub $8,%rsp
    mov %rsp,idle_probe_bad_stack_seen(%rip)
    call _O_runtime__scheduler__enable_personality_idle
    add $8,%rsp
    pop %r11
    mov %r11,%rsp
    ret
.bss
.balign 8
.global idle_probe_bad_stack_seen
idle_probe_bad_stack_seen:
    .skip 8
#endif

.section .note.GNU-stack,"",@progbits
