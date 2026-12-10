// SPDX-License-Identifier: GPL-2.0-only
/* Built-in, administrator-controlled supplemental inode protection.
 * No path resolution, allocation or sleeping occurs in a permission hook.
 * The normal LSM dispatcher preserves every earlier/later module's denial.
 */
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/lsm_hooks.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ostadix_lsm.h"

struct ostadix_policy {
	u32 count;
	struct file *files[OSTADIX_LSM_MAX_INODES];
	atomic64_t denied[OSTADIX_LSM_HOOKS];
};

static DEFINE_MUTEX(ostadix_policy_lock);
static struct ostadix_policy __rcu *ostadix_policy;
static u64 ostadix_generation;
static bool ostadix_initialized __ro_after_init;

static bool ostadix_initial_root(void)
{
	const struct cred *cred = current_cred();

	return uid_eq(cred->uid, GLOBAL_ROOT_UID) &&
	       uid_eq(cred->euid, GLOBAL_ROOT_UID) &&
	       uid_eq(cred->suid, GLOBAL_ROOT_UID) &&
	       uid_eq(cred->fsuid, GLOBAL_ROOT_UID);
}

static int ostadix_check_inode(struct inode *inode, unsigned int hook)
{
	struct ostadix_policy *policy;
	u32 i;
	int ret = 0;

	if (!inode || ostadix_initial_root())
		return 0;

	/* inode_permission also runs during an RCU path walk (MAY_NOT_BLOCK). */
	rcu_read_lock();
	policy = rcu_dereference(ostadix_policy);
	if (policy) {
		for (i = 0; i < policy->count; i++) {
			if (file_inode(policy->files[i]) != inode)
				continue;
			atomic64_inc(&policy->denied[hook]);
			ret = -EPERM;
			break;
		}
	}
	rcu_read_unlock();
	return ret;
}

static int ostadix_inode_permission(struct inode *inode, int mask)
{
	return ostadix_check_inode(inode, OSTADIX_LSM_INODE);
}

static int ostadix_file_permission(struct file *file, int mask)
{
	return ostadix_check_inode(file_inode(file), OSTADIX_LSM_FILE);
}

static int ostadix_mmap_file(struct file *file, unsigned long reqprot,
			   unsigned long prot, unsigned long flags)
{
	return file ? ostadix_check_inode(file_inode(file), OSTADIX_LSM_MMAP) : 0;
}

static void ostadix_free_policy(struct ostadix_policy *policy)
{
	u32 i;

	if (!policy)
		return;
	for (i = 0; i < policy->count; i++) {
		if (policy->files[i])
			fput(policy->files[i]);
	}
	kfree(policy);
}

static long ostadix_set_policy(void __user *arg)
{
	struct ostadix_lsm_set request;
	struct ostadix_policy *policy;
	struct inode *inode;
	u32 i, j;
	int ret = 0;

	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	if (request.abi_version != OSTADIX_LSM_ABI_VERSION ||
	    request.flags || request.reserved || !request.count ||
	    request.count > OSTADIX_LSM_MAX_INODES)
		return -EINVAL;
	for (i = request.count; i < OSTADIX_LSM_MAX_INODES; i++) {
		if (request.fds[i] != -1)
			return -EINVAL;
	}
	policy = kzalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy)
		return -ENOMEM;
	policy->count = request.count;
	for (i = 0; i < OSTADIX_LSM_HOOKS; i++)
		atomic64_set(&policy->denied[i], 0);

	for (i = 0; i < policy->count; i++) {
		/* fget_raw intentionally accepts O_PATH, including directory FDs. */
		policy->files[i] = fget_raw(request.fds[i]);
		if (!policy->files[i]) {
			ret = -EBADF;
			goto out;
		}
		inode = file_inode(policy->files[i]);
		if ((!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode)) ||
		    IS_PRIVATE(inode)) {
			ret = -EINVAL;
			goto out;
		}
		for (j = 0; j < i; j++) {
			if (inode == file_inode(policy->files[j])) {
				ret = -EEXIST;
				goto out;
			}
		}
	}

	mutex_lock(&ostadix_policy_lock);
	if (request.expected_generation != ostadix_generation) {
		ret = -ESTALE;
	} else if (rcu_access_pointer(ostadix_policy)) {
		ret = -EBUSY;
	} else {
		rcu_assign_pointer(ostadix_policy, policy);
		ostadix_generation++;
		policy = NULL;
	}
	mutex_unlock(&ostadix_policy_lock);
out:
	ostadix_free_policy(policy);
	return ret;
}

static long ostadix_clear_policy(void __user *arg)
{
	struct ostadix_lsm_clear request;
	struct ostadix_policy *policy;

	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	if (request.abi_version != OSTADIX_LSM_ABI_VERSION || request.reserved)
		return -EINVAL;
	mutex_lock(&ostadix_policy_lock);
	if (request.expected_generation != ostadix_generation) {
		mutex_unlock(&ostadix_policy_lock);
		return -ESTALE;
	}
	policy = rcu_replace_pointer(ostadix_policy, NULL,
				    lockdep_is_held(&ostadix_policy_lock));
	if (policy) {
		ostadix_generation++;
		/* Keep SET serialized until every reader of the old table has left. */
		synchronize_rcu();
	}
	mutex_unlock(&ostadix_policy_lock);
	ostadix_free_policy(policy);
	return 0;
}

static long ostadix_get_status(void __user *arg)
{
	struct ostadix_lsm_status status = {
		.abi_version = OSTADIX_LSM_ABI_VERSION,
	};
	struct ostadix_policy *policy;
	struct inode *inode;
	u32 i;

	mutex_lock(&ostadix_policy_lock);
	status.generation = ostadix_generation;
	policy = rcu_dereference_protected(ostadix_policy,
					 lockdep_is_held(&ostadix_policy_lock));
	if (policy) {
		status.active = 1;
		status.count = policy->count;
		for (i = 0; i < OSTADIX_LSM_HOOKS; i++)
			status.denied[i] = atomic64_read(&policy->denied[i]);
		for (i = 0; i < policy->count; i++) {
			inode = file_inode(policy->files[i]);
			status.inodes[i].ino = inode->i_ino;
			status.inodes[i].dev = inode->i_sb->s_dev;
			status.inodes[i].kind = S_ISDIR(inode->i_mode) ?
				OSTADIX_LSM_DIRECTORY : OSTADIX_LSM_REGULAR;
		}
	}
	mutex_unlock(&ostadix_policy_lock);
	return copy_to_user(arg, &status, sizeof(status)) ? -EFAULT : 0;
}

static int ostadix_control_open(struct inode *inode, struct file *file)
{
	return ostadix_initial_root() ? nonseekable_open(inode, file) : -EPERM;
}

static long ostadix_control_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	/* Recheck on every operation: an open FD may be passed or credentials dropped. */
	if (!ostadix_initial_root())
		return -EPERM;
	switch (cmd) {
	case OSTADIX_LSM_SET:
		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		return ostadix_set_policy((void __user *)arg);
	case OSTADIX_LSM_STATUS:
		if (!(file->f_mode & FMODE_READ))
			return -EBADF;
		return ostadix_get_status((void __user *)arg);
	case OSTADIX_LSM_CLEAR:
		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		return ostadix_clear_policy((void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ostadix_control_ops = {
	.open = ostadix_control_open,
	.unlocked_ioctl = ostadix_control_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
	.llseek = no_llseek,
};

static int __init ostadix_securityfs_init(void)
{
	struct dentry *directory, *control;

	if (!ostadix_initialized)
		return 0;
	directory = securityfs_create_dir("ostadix", NULL);
	if (IS_ERR(directory))
		return PTR_ERR(directory);
	control = securityfs_create_file("control", 0600, directory, NULL,
					 &ostadix_control_ops);
	if (IS_ERR(control)) {
		securityfs_remove(directory);
		return PTR_ERR(control);
	}
	return 0;
}
late_initcall(ostadix_securityfs_init);

static struct security_hook_list ostadix_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_permission, ostadix_inode_permission),
	LSM_HOOK_INIT(file_permission, ostadix_file_permission),
	LSM_HOOK_INIT(mmap_file, ostadix_mmap_file),
};

static int __init ostadix_lsm_init(void)
{
	security_add_hooks(ostadix_hooks, ARRAY_SIZE(ostadix_hooks), "ostadix");
	ostadix_initialized = true;
	pr_info("ostadix: built-in inode guard initialized; policy inactive\n");
	return 0;
}

DEFINE_LSM(ostadix) = {
	.name = "ostadix",
	.init = ostadix_lsm_init,
};
