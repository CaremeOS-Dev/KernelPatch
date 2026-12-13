// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * KernelPatch LKM entry. Loads via insmod, resolves symbols, scans for the
 * trusted APatch manager, and hooks syscall 45 as the supercall channel.
 */
#include <linux/module.h>
#include <linux/version.h>

#include "../include/kp_lkm.h"
#include "../infra/patch_memory.h"
#include "../infra/symbol_resolver.h"
#include "../infra/syscall_table.h"
#include "../hook/hook_runtime.h"
#include "../manager/manager.h"
#include "../supercall/accctl.h"
#include "../supercall/kstorage.h"
#include "../supercall/sucompat.h"
#include "../supercall/sucompat_hook.h"
#include "../supercall/supercall.h"
#include "../kpm/module.h"
#include "../infra/secpass.h"

/*
 * Some A12-5.10 third-party kernels advertise CC_HAVE_STACKPROTECTOR_SYSREG but
 * don't provide __stack_chk_guard for modules; the DDK toolchain then generates
 * references to it. Manually provide it (same workaround as KernelSU).
 */
#if defined(CONFIG_STACKPROTECTOR) && defined(CONFIG_ARM64) && defined(MODULE) && \
    !defined(CONFIG_STACKPROTECTOR_PER_TASK)
#include <linux/random.h>
#include <linux/stackprotector.h>

unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init setup_stack_chk_guard(void)
{
	unsigned long canary;
	get_random_bytes(&canary, sizeof(canary));
	canary ^= LINUX_VERSION_CODE;
	canary &= CANARY_MASK;
	__stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelpatch_init_early(void)
{
	asm("mov x19, x30;"
	    "bl setup_stack_chk_guard;"
	    "mov x30, x19;"
	    "b kernelpatch_init;");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

int __init kernelpatch_init(void)
{
	int rc;
	/* Which pieces this attempt installed. See the unwind label: a module whose
	 * init returns an error has its memory freed, so anything still hooked into
	 * it would be a jump into freed pages. */
	bool have_kcfi = false;
	bool have_supercall = false;
	bool have_sucompat = false;
	bool have_lsm = false;

	logki("KernelPatch LKM loading (version %x, kernel %x)\n", kpver, (unsigned)LINUX_VERSION_CODE);

	kp_symres_init();

#ifdef KP_LKM_PROBE_ONLY
	/*
	 * Bring-up build: resolve every symbol the armv7 port depends on, print a
	 * pass/fail line for each, then return success without installing anything.
	 *
	 * This format is deliberate. On a device whose dmesg is replaced by a stub
	 * that refuses to run, a bare errno cannot say *which* kernel symbol is
	 * missing; a table like this can. And returning success keeps the two
	 * failure modes apart:
	 *
	 *   probe loads + table is all OK  ->  loading, relocation and symbol lookup
	 *                                     all work, so a later crash in the full
	 *                                     build can only come from hook installation
	 *   probe loads + some lines 0    ->  that exact symbol is absent on this
	 *                                     kernel and the port has to stop using it
	 *   probe does not load at all    ->  the problem is in the ELF/modversions
	 *                                     layer, not in the code
	 */
	{
		static const char *const kp_probe_syms[] = {
			/* bootstrap + resolver */
			"kallsyms_lookup_name", "kallsyms_on_each_symbol",
			/* syscall hijack */
			"sys_call_table",
			/* memory patching */
			"set_memory_rw", "set_memory_ro", "patch_text", "_stext", "_etext",
			/* cred/su */
			"commit_creds", "prepare_creds", "prepare_kernel_cred",
			"abort_creds", "init_cred",
			/* task iteration used by the allowlist */
			"init_task", "find_get_task_by_vpid",
			/* SELinux scontext translation */
			"security_secctx_to_secid",
		};
		unsigned int i;
		unsigned int ok = 0, miss = 0;

		for (i = 0; i < sizeof(kp_probe_syms) / sizeof(kp_probe_syms[0]); i++) {
			unsigned long a = kp_resolve_symbol(kp_probe_syms[i]);
			if (a) {
				ok++;
				logki("PROBE ok   %-28s %lx\n", kp_probe_syms[i], a);
			} else {
				miss++;
				logki("PROBE MISS %-28s (not in kallsyms)\n", kp_probe_syms[i]);
			}
		}
		logki("PROBE build: %u resolved, %u missing, nothing installed\n", ok, miss);
	}
	return 0;
#endif

	rc = kp_syscall_table_init();
	if (rc)
		return rc;

	rc = kp_patch_memory_init();
	if (rc)
		return rc;

	rc = kp_kstorage_init();
	if (rc)
		return rc;

	rc = kp_accctl_init();
	if (rc)
		return rc;

	rc = kp_sucompat_init();
	if (rc)
		return rc;

	/* Auto-apply APatch config (su path + package allowlist) from
	 * /data/adb/ap. Only used on jailbroken devices where those files exist
	 * at insmod time; the supercall path remains the manager's fallback. */
	kp_su_load_config();

#ifdef KP_LKM_NO_SUCOMPAT_HOOK
	/*
	 * Minimal build: no inline hook is installed anywhere, so neither the
	 * executable-memory allocator (hook_runtime) nor the CFI bypass is needed.
	 * Skipping them removes two dependencies -- module_alloc/set_memory_x and the
	 * arm64 CFI symbols -- from the build whose only purpose is to prove the
	 * sys_call_table write works. kp_supercall_install() below uses kp_patch_text,
	 * which does not go through the hook runtime.
	 */
	logkw("build: hook runtime and CFI bypass disabled (nothing is inline-hooked)\n");
#else
	rc = kp_hook_runtime_init();
	if (rc)
		/* No executable-memory path for hook trampolines (set_memory_x and
		 * execmem_alloc both missing). Continuing would call a NULL allocator
		 * and crash the kernel; fail the load cleanly instead. */
		goto unwind;

	rc = kp_bypass_kcfi();
	if (rc) {
		logkw("CFI bypass failed: %d\n", rc);
	} else {
		have_kcfi = true;
	}
#endif

	rc = kp_kpm_init();
	if (rc)
		logkw("kpm loader init failed: %d (KPM supercalls will return -ENOSYS)\n", rc);

	rc = kp_supercall_install();
	if (rc)
		goto unwind;
	have_supercall = true;

#ifdef KP_LKM_NO_SUCOMPAT_HOOK
	/*
	 * Risk-slicing build. The supercall channel is one write to sys_call_table; the
	 * sucompat hooks are inline patches on execve/getname_flags, which go through
	 * the instruction relocator and are the part most likely to misbehave on a new
	 * architecture. Building with this defined gives a module that exercises only
	 * the syscall-table write, so a crash separates the two instead of blaming both.
	 */
	logkw("build: sucompat inline hooks disabled (supercall channel only)\n");
#else
	rc = kp_sucompat_hook_init();
	if (rc)
		goto unwind;
	have_sucompat = true;
#endif

	/* Synchronous manager scan; runs in the caller's (root) context so SELinux
	 * allows reading /data. The appid may still be invalid if the manager is
	 * not installed yet; the supercall handler re-checks per call. */
	kp_manager_init();

#ifdef KP_LKM_NO_SUCOMPAT_HOOK
	/*
	 * The rename hook is an *inline* hook too -- it patches security_path_rename
	 * in the text mapping, so it needs the executable-memory allocator and the
	 * instruction relocator, exactly like the sucompat hooks. Leaving it in would
	 * have defeated the point of this build: a crash could still have come from
	 * inline patching while the log said "supercall channel only".
	 *
	 * Consequence: this build cannot re-crown the manager after the package
	 * manager rewrites packages.list, so the manager has to be installed before
	 * the module is loaded. That is the price of a build whose only kernel write
	 * is sys_call_table[nr].
	 */
	logkw("build: rename LSM hook disabled (only sys_call_table is written)\n");
#else
	/* Re-derive the manager uid when the package manager swaps in a fresh
	 * packages.list (e.g. after the manager app is updated/reinstalled). */
	hook_rename_lsm();
	have_lsm = true;
#endif

	logki("KernelPatch LKM ready\n");
	return 0;

unwind:
	/*
	 * Undo whatever this attempt installed, in the reverse order of installation.
	 *
	 * This is not tidiness. When a module's init returns an error the kernel frees
	 * the module's memory, so a hook that was already installed and whose
	 * trampoline or target lives in this module becomes a jump into freed pages --
	 * a panic on the next call, at a time and place unrelated to the load that
	 * caused it. On a first bring-up of a new architecture a half-finished install
	 * is the *expected* case, so every failing step has to clean up after itself.
	 */
	logkw("LKM init failed (%d), unwinding what was installed\n", rc);
	if (have_lsm) {
		hook_rename_lsm_exit();
	}
	if (have_sucompat) {
		kp_sucompat_hook_exit();
	}
	if (have_supercall) {
		kp_supercall_uninstall();
	}
	if (have_kcfi) {
		kp_bypass_kcfi_exit();
	}
	logkw("LKM init: nothing left installed\n");
	return rc;
}

static void __exit kernelpatch_exit(void)
{
#ifndef KP_LKM_NO_SUCOMPAT_HOOK
	kp_sucompat_hook_exit();
#endif
	hook_rename_lsm_exit();
	kp_supercall_uninstall();
	/* Unhook the CFI bypass last so it shields the other teardown from
	 * spurious CFI failures on LKM/KPM text. */
	kp_bypass_kcfi_exit();
	logki("KernelPatch LKM unloaded\n");
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelpatch_init_early);
#else
module_init(kernelpatch_init);
#endif
module_exit(kernelpatch_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("bmax121");
MODULE_DESCRIPTION("KernelPatch LKM");
MODULE_VERSION(KP_LKM_VERSION_STRING);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
