#ifndef OSTADIX_RV_USER_IMAGE_H
#define OSTADIX_RV_USER_IMAGE_H

/* Single-hart, single-process static RV64 Linux execution gate. The caller
 * provides a verified ELF and rv_boot_random() for Linux's initial AT_RANDOM. */
#define RV_USER_STACK_SIZE (128UL * 1024UL)
int rv_user_load(const unsigned char *elf, unsigned long size);
void rv_user_enter(void) __attribute__((noreturn));
void *rv_user_span(unsigned long addr, unsigned long len, int writable);
unsigned long rv_user_brk(unsigned long requested);
long rv_user_mprotect(unsigned long addr, unsigned long len, unsigned long prot);

#endif
