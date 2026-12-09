/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef OSTADIX_GUARD_POLICY_H
#define OSTADIX_GUARD_POLICY_H

/* Kernel dev_t uses MKDEV(major, minor), not userspace stat.st_dev encoding. */
struct guard_key {
    unsigned long long ino;
    unsigned int dev;
    unsigned int reserved;
};

enum guard_hook { GUARD_INODE, GUARD_FILE, GUARD_MMAP, GUARD_HOOKS };
#define GUARD_MAX_INODES 16

#endif
