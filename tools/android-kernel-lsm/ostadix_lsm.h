/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_OSTADIX_LSM_H
#define _UAPI_OSTADIX_LSM_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define OSTADIX_LSM_ABI_VERSION 1U
#define OSTADIX_LSM_MAX_INODES 16U
#define OSTADIX_LSM_HOOKS 3U
#define OSTADIX_LSM_CONTROL "/sys/kernel/security/ostadix/control"

enum ostadix_lsm_hook {
	OSTADIX_LSM_INODE,
	OSTADIX_LSM_FILE,
	OSTADIX_LSM_MMAP,
};

enum ostadix_lsm_kind {
	OSTADIX_LSM_DIRECTORY = 1,
	OSTADIX_LSM_REGULAR = 2,
};

/* Unused descriptors must be -1. The kernel retains references, not FD numbers.
 * SET is accepted only while inactive; replacing an active policy requires CLEAR.
 * Root-private production paths are validated by the administrator controller.
 */
struct ostadix_lsm_set {
	__u32 abi_version;
	__u32 count;
	__u32 flags;             /* Must be zero. */
	__u32 reserved;          /* Must be zero. */
	__u64 expected_generation; /* Compare-and-set against STATUS generation. */
	__s32 fds[OSTADIX_LSM_MAX_INODES];
};

struct ostadix_lsm_clear {
	__u32 abi_version;
	__u32 reserved;          /* Must be zero. */
	__u64 expected_generation;
};

struct ostadix_lsm_inode {
	__u64 ino;
	__u32 dev;               /* Kernel MKDEV encoding, not userspace st_dev. */
	__u32 kind;
};

struct ostadix_lsm_status {
	__u32 abi_version;
	__u32 active;
	__u32 count;
	__u32 reserved;
	__u64 generation;        /* Increments on SET and active-to-inactive CLEAR. */
	__u64 denied[OSTADIX_LSM_HOOKS];
	struct ostadix_lsm_inode inodes[OSTADIX_LSM_MAX_INODES];
};

#define OSTADIX_LSM_SET _IOW('O', 0x60, struct ostadix_lsm_set)
#define OSTADIX_LSM_STATUS _IOR('O', 0x61, struct ostadix_lsm_status)
#define OSTADIX_LSM_CLEAR _IOW('O', 0x62, struct ostadix_lsm_clear)

#endif
