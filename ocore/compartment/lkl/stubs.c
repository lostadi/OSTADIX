/* Placeholders for the two host calls lkl.o makes directly; C1 replaces them
 * with verified gates into the host. */
void lkl_bug(const char *fmt, ...) { (void)fmt; __builtin_trap(); }
int lkl_printf(const char *fmt, ...) { (void)fmt; return 0; }
