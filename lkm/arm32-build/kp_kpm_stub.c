// KernelPatch LKM -- armv7 build: KPM loader stubs.
//
// lkm/kpm/ is excluded from the armv7 link because its relocation engine is written
// against the AArch64 relocation types (R_AARCH64_ABS64, R_AARCH64_PREL32,
// R_AARCH64_MOVW_*). Porting it to R_ARM_* is a separate piece of work and the
// jailbreak path does not need it: supercall, su, kstorage and the sucompat hooks
// are all implemented in lkm/supercall and lkm/hook, which do build for armv7.
//
// These stubs keep the dispatcher linkable and make the unsupported feature report
// itself honestly (-ENOSYS) instead of failing the whole module load. The manager
// already treats -ENOSYS from a KPM supercall as "this kernel cannot load KPMs".
//
// kp_kpm_init() returns -ENOSYS rather than 0 so the log line in core/init.c says
// exactly what is going on: "kpm loader init failed: -38 (KPM supercalls will return
// -ENOSYS)".

#include <linux/types.h>
#include <linux/uaccess.h>

#include "../include/kp_lkm.h"
#include "../kpm/module.h"

int kp_kpm_init(void)
{
	logkw("armv7 build: KPM loader not ported, supercalls will return -ENOSYS\n");
	return -ENOSYS;
}

bool kp_kpm_cfi_allowed_addr(unsigned long addr)
{
	(void)addr;
	return false;
}

long kp_kpm_load_sc(const char __user *upath, const char __user *uargs, void __user *reserved)
{
	(void)upath;
	(void)uargs;
	(void)reserved;
	return -ENOSYS;
}

long kp_kpm_control_sc(const char __user *uname, const char __user *uctl_args,
		       char __user *out_msg, int outlen)
{
	(void)uname;
	(void)uctl_args;
	(void)out_msg;
	(void)outlen;
	return -ENOSYS;
}

long kp_kpm_unload_sc(const char __user *uname, void __user *reserved)
{
	(void)uname;
	(void)reserved;
	return -ENOSYS;
}

long kp_kpm_nums_sc(void)
{
	return -ENOSYS;
}

long kp_kpm_list_sc(char __user *names, int len)
{
	(void)names;
	(void)len;
	return -ENOSYS;
}

long kp_kpm_info_sc(const char __user *uname, char __user *out_info, int out_len)
{
	(void)uname;
	(void)out_info;
	(void)out_len;
	return -ENOSYS;
}
