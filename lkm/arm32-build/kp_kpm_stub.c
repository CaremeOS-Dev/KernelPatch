// KernelPatch LKM -- armv7 build: KPM loader stubs (HISTORICAL, NOT COMPILED).
//
// This file was the armv7 placeholder while lkm/kpm/ (the KPM loader) was
// excluded from the arm32 link: its relocation engine was AArch64-only, so
// these stubs made every KPM supercall answer -ENOSYS instead of failing the
// module load.
//
// The arm32 KPM loader is now ported (ELF32/SHT_REL applier in lkm/kpm/relo.c,
// EM_ARM + armv7 memory/icache handling in lkm/kpm/module.c, pgtable_entry and
// the compat symbol table in lkm/kpm/symbols.c), and link-lkm.sh compiles
// lkm/kpm/*.c instead of this file. Keep it only as a reference for what the
// unsupported-feature behaviour used to be -- do not add it back to the link.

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
