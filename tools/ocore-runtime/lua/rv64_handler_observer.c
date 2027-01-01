#define _GNU_SOURCE
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <stdlib.h>
void __GI___pthread_cleanup_upto(__jmp_buf target, char *frame) {
    if (!target || !frame || ((uintptr_t)frame & 15) || ((uintptr_t)target & 7)) _Exit(101);
    if (write(2,"U",1)!=1) _Exit(102);
}
int __GI___sigprocmask(int mode, const sigset_t *in, sigset_t *out) {
    (void)mode;(void)in;(void)out;
    _Exit(103);
}
_Noreturn void __stack_chk_fail_local(void){_Exit(104);}
