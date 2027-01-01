# Linux x86-64 process entry. Use only the upstream object and this probe.
.globl _start
.type _start,@function
_start:
  cld
  call probe
  mov %eax,%edi
  mov $60,%eax
  syscall
  ud2
.section .note.GNU-stack,"",@progbits
