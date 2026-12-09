/* Shared Clang-built observer; only branch-body.c is the source-lowered unit. */
#include <asm/hwcap.h>
#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/prctl.h>

extern long protected_caller(long);
static long (*volatile entry)(long) = protected_caller;

int main(void) {
    const long inputs[] = {-17, 0, 1, 9, 12345};
    long result = 0;
    for (unsigned index = 0; index < sizeof(inputs) / sizeof(inputs[0]); ++index)
        result += entry(inputs[index]);
    unsigned long hwcap = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    errno = 0;
    int keys = prctl(PR_PAC_GET_ENABLED_KEYS, 0UL, 0UL, 0UL, 0UL);
    int keys_errno = errno;
    printf("result=%ld paca=%u bti=%u pac_keys=%d keys_errno=%d\n", result,
           (unsigned)((hwcap & HWCAP_PACA) != 0),
           (unsigned)((hwcap2 & HWCAP2_BTI) != 0), keys, keys_errno);
    return result != 49412;
}
