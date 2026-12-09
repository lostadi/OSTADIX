/* SPDX-License-Identifier: GPL-2.0-only */
#define main original_probe_main
#include "probe.c"
#undef main
#include <assert.h>

int main(void) {
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) _exit(7);
    pid_t reaped = child;
    assert(wait_child(&child) == -1);
    assert(child == -1);

    child = reaped;
    assert(wait_child(&child) == -1);
    assert(child == -1);

    child = fork();
    assert(child >= 0);
    if (child == 0) { for (;;) pause(); }
    assert(kill(child, SIGKILL) == 0);
    assert(wait_child(&child) == -1);
    assert(child == -1);

    child = fork();
    assert(child >= 0);
    if (child == 0) _exit(0);
    assert(wait_child(&child) == 0);
    assert(child == -1);
    puts("PASS: nonzero, ECHILD, signaled, and zero exits clear child ownership");
    return 0;
}
