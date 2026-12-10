/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef OSTADIX_GUARD_RUNTIME_H
#define OSTADIX_GUARD_RUNTIME_H
#include <stdint.h>
#include "policy.h"

struct guard_runtime;
struct guard_runtime *guard_new(void);
int guard_add_fd(struct guard_runtime *guard, int fd);
int guard_attach(struct guard_runtime *guard);
void guard_destroy(struct guard_runtime *guard);
int guard_counts(struct guard_runtime *guard, uint64_t counts[GUARD_HOOKS]);
int guard_map_fd(struct guard_runtime *guard);
int guard_self_test(void);
#endif
