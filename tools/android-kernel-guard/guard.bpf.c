/* SPDX-License-Identifier: GPL-2.0-only
 * Supplemental access control for explicitly registered Ostadix inodes.
 * No path traversal, signals, arbitrary kernel writes, or hidden objects.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"

/* CO-RE resolves these fields against the running kernel's BTF. */
typedef struct { unsigned int val; } kuid_t;
struct cred { kuid_t uid, euid, suid, fsuid; }
    __attribute__((preserve_access_index));
struct task_struct { const struct cred *cred; }
    __attribute__((preserve_access_index));
struct super_block { unsigned int s_dev; }
    __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; struct super_block *i_sb; }
    __attribute__((preserve_access_index));
struct file { struct inode *f_inode; }
    __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, GUARD_MAX_INODES);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct guard_key);
    __type(value, unsigned int);
} guarded SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, GUARD_HOOKS);
    __uint(map_flags, BPF_F_RDONLY); /* Read-only through userspace syscalls. */
    __type(key, unsigned int);
    __type(value, unsigned long long);
} denied SEC(".maps");

static __always_inline int check_inode(struct inode *inode, int ret, unsigned int hook)
{
    /* Never override another LSM/BPF program's rejection, including for root. */
    if (ret) return ret;
    if (!inode || !inode->i_sb) return 0;
    struct guard_key key = { .ino = inode->i_ino, .dev = inode->i_sb->s_dev };
    if (!bpf_map_lookup_elem(&guarded, &key)) return 0;

    /* Kernel kuid values, not namespace-translated bpf_get_current_uid_gid(). */
    struct task_struct *task = bpf_get_current_task_btf();
    const struct cred *cred = task->cred;
    if (cred && cred->uid.val == 0 && cred->euid.val == 0 &&
            cred->suid.val == 0 && cred->fsuid.val == 0) return 0;
    unsigned long long *count = bpf_map_lookup_elem(&denied, &hook);
    if (count) (*count)++;
    return -1; /* EPERM; preserves ordinary DAC and SELinux as additional gates. */
}

SEC("lsm/inode_permission")
int BPF_PROG(ostadix_inode, struct inode *inode, int mask, int ret)
{
    return check_inode(inode, ret, GUARD_INODE);
}

SEC("lsm/file_permission")
int BPF_PROG(ostadix_file, struct file *file, int mask, int ret)
{
    if (ret || !file) return ret;
    return check_inode(file->f_inode, 0, GUARD_FILE);
}

SEC("lsm/mmap_file")
int BPF_PROG(ostadix_mmap, struct file *file, unsigned long reqprot,
        unsigned long prot, unsigned long flags, int ret)
{
    if (ret || !file) return ret;
    return check_inode(file->f_inode, 0, GUARD_MMAP);
}

char LICENSE[] SEC("license") = "GPL";
