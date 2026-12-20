// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * Intercept execve of the su binary (/system/bin/kp). When a su-allowed or
 * manager uid execs it, grant root inline (kp_commit_su) and redirect the exec
 * to the shell (/system/bin/sh). Ported from KP's handle_before_execve, minus
 * the apd daemon branch (framework).
 */
#include "sucompat_hook.h"
#include "accctl.h"
#include "sucompat.h"

#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <scdefs.h>

#include "../include/kp_lkm.h"
#include "../infra/syscall_table.h"
#include "../manager/manager.h"
#include <hook.h>

/* Symbolic, not a literal: <linux/unistd.h> pulls the arch table, so this is 221 on
 * arm64 and 11 on arm32. Verified for the armv7 build by compiling a probe --
 * (0 + 11) -- because getting this wrong hooks an unrelated syscall, which is exactly
 * the mistake the supercall slot made with arm32 loop 45 (sys_brk). */
#define KP_EXECVE_NR __NR_execve
#define KP_SH_PATH SH_PATH       /* /system/bin/sh */

static kp_syscall_fn_t kp_orig_execve;
/* Resolved getname_flags address, kept so the inline hook can be removed on
 * module exit (otherwise rmmod leaves a branch into freed module memory). */
static unsigned long kp_getname_flags_addr;

/* Defined below with the getname_flags helpers; the execve handlers above it
 * need it, so it is forward-declared here. */
static const char *kp_default_sctx(uid_t uid);

/* Parse the -Z <sctx> option from a SUPERCMD argv: "truncate <key> -Z <sctx>".
 * Returns a static buffer (KP's profile.scontext) or NULL if absent.
 *
 * Takes the argv user pointer directly rather than a struct pt_regs: arm32
 * sys_call_table entries receive raw syscall arguments (see kp_syscall_fn_t),
 * so the two execve handlers below have no pt_regs to share. */
static const char *kp_get_supercmd_sctx_argv(char __user **uargv)
{
	static char sctx[SUPERCALL_SCONTEXT_LEN];
	int i;

	if (!uargv)
		return NULL;

	/* argv layout: [0]=truncate [1]=key [2..]=options. Walk args 2.. */
	for (i = 2; i < 16; i++) {
		char __user *arg;
		char buf[64];

		if (copy_from_user(&arg, &uargv[i], sizeof(arg)))
			break;
		if (!arg)
			break;
		if (strncpy_from_user(buf, arg, sizeof(buf)) <= 0)
			break;
		if (buf[0] != '-')
			break; /* options end at first non-option */
		if (buf[1] == 'Z') {
			char __user *sctx_arg;
			if (copy_from_user(&sctx_arg, &uargv[i + 1], sizeof(sctx_arg)))
				break;
			if (!sctx_arg)
				break;
			if (strncpy_from_user(sctx, sctx_arg, sizeof(sctx)) > 0) {
				sctx[sizeof(sctx) - 1] = '\0';
				return sctx;
			}
			break;
		}
	}
	return NULL;
}

/* Grant root and repoint the execve to apd (su only, if installed) or sh.
 * @su_exec: true when the intercepted binary is an actual su invocation (so a
 * -c/-u command must be preserved for apd's root_shell); false for SUPERCMD
 * (truncate <key> -Z <sctx>), which is a plain root shell request that sh
 * should get with no args. Overwrites the caller's user-space filename buffer
 * and argv in place.
 * @sctx: SELinux context to switch to.
 *
 * Returns true when the caller should continue with the real execve (the user
 * arguments were rewritten in place), false to pass through untouched. The two
 * syscall handlers below own the only arch-specific part -- how the filename and
 * argv user pointers are fetched from the register frame and how the original
 * execve is called -- so the privilege/redirect logic exists once.
 */
static bool kp_apply_redirect(char __user *ufilename, char __user **uargv,
			      const char *what, uid_t uid, bool su_exec,
			      bool manager_exec, const char *sctx)
{
	const char *target = KP_SH_PATH;
	struct file *fp;
	bool use_apd = false;

	logki("execve %s by uid %u: granting root (sctx=%s)\n", what, uid,
	      sctx ? sctx : "(kernel)");
	kp_commit_su(0, sctx);

	/* apd is the full su daemon (handles -c/-s/-u/-l/-p/pty), so a real su
	 * exec goes to it. SUPERCMD stays on sh: apd's root_shell would parse
	 * the supercmd's "<key> -Z <sctx>" args with getopts and fail, whereas
	 * sh (no args) gives the manager its interactive root shell. */
	/* Keep manager launches on the direct shell path.  APatch uses its own
	 * SUPERCMD/root-shell bootstrap; sending a manager-owned su exec back to
	 * apd re-enters userspace dispatch and breaks that bootstrap.  Granted
	 * applications still need apd so their su arguments are honoured. */
	if (su_exec && !manager_exec) {
		fp = filp_open(APD_PATH, O_RDONLY | O_NOFOLLOW, 0);
		if (!IS_ERR(fp)) {
			filp_close(fp, NULL);
			target = APD_PATH;
			use_apd = true;
		}
	}
	logki("redirect to %s\n", target);

	/* Overwrite the filename buffer with the target path. */
	if (copy_to_user(ufilename, target, strlen(target) + 1)) {
		logkw("failed to overwrite filename buffer\n");
		return false;
	}

	if (use_apd) {
		/* apd dispatches on argv[0] ending in "su"/"kp": write a su-style
		 * name onto the user stack and repoint argv[0] to it. Keep the
		 * rest of argv intact so apd's root_shell() sees -c/-u/... args. */
		uintptr_t sp = current_user_stack_pointer();
		char __user *arg0;

		sp -= strlen(LEGACY_SU_PATH) + 1;
		sp &= ~(uintptr_t)7; /* 32-bit clean: 8-byte stack alignment on both arches */
		arg0 = (char __user *)sp;
		if (copy_to_user(arg0, LEGACY_SU_PATH, strlen(LEGACY_SU_PATH) + 1)) {
			logkw("failed to write su argv[0]\n");
			return false;
		}
		if (copy_to_user(&uargv[0], &arg0, sizeof(arg0))) {
			logkw("failed to rewrite argv[0]\n");
			return false;
		}
	} else if (!(su_exec && !manager_exec)) {
		/* Manager and SUPERCMD root shells take no arguments. Real su
		 * without apd keeps argv as-is: sh treats "-c <cmd>" naturally,
		 * so "su -c id" still runs the command instead of dropping it. */
		char __user *nullp = NULL;
		if (copy_to_user(&uargv[1], &nullp, sizeof(nullp))) {
			logkw("failed to rewrite argv[1]\n");
			return false;
		}
	}

	return true;
}

#if !(defined(__arm__) && !defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER))
static long kp_execve_handler(const struct pt_regs *regs)
{
	uid_t uid = from_kuid(current_user_ns(), current_uid());
	char __user *ufilename = (char __user *)KP_REGS(regs)[0];
	char __user **uargv = (char __user **)KP_REGS(regs)[1];
	char filename[SU_PATH_MAX_LEN];
	long flen;
	bool su_ok, mgr_ok, is_su_bin;
	const char *su_path, *sctx;

	/* Debug: log every execve from a su-allowed/manager uid (may be chatty). */
	if (ufilename && (kp_is_su_allow_uid(uid) || kp_is_manager_uid(uid))) {
		flen = strncpy_from_user(filename, ufilename, sizeof(filename));
		if (flen > 0)
			logki("execve uid=%u path=%s (su_path=%s)\n", uid, filename, kp_su_get_path());
		else
			logki("execve uid=%u path=<unreadable> (su_path=%s)\n", uid, kp_su_get_path());
	}

	/* Only su-allowed / manager uids trigger the interception. */
	mgr_ok = kp_is_manager_uid(uid);
	su_ok = kp_is_su_allow_uid(uid);
	if (!su_ok && !mgr_ok)
		goto passthrough;

	if (!ufilename)
		goto passthrough;
	flen = strncpy_from_user(filename, ufilename, sizeof(filename));
	if (flen <= 0)
		goto passthrough;

	/* su binary: match any path an app may exec, not just the configured one.
	 * The manager resets su_path to /system/bin/su at install, but that reset
	 * (SUPERCALL_SU_RESET_PATH) can be missed if the manager wasn't crowned
	 * yet, and some apps exec /system/bin/kp or a bare "su"/"kp" via PATH.
	 * Matching all of them is what makes a granted app actually get root. */
	su_path = kp_su_get_path();
	is_su_bin = strcmp(filename, su_path) == 0 ||
		    strcmp(filename, LEGACY_SU_PATH) == 0 ||
		    strcmp(filename, SU_PATH) == 0;
	if (!is_su_bin && (strcmp(filename, "su") == 0 || strcmp(filename, "kp") == 0))
		is_su_bin = true;
	if (is_su_bin) {
		if (kp_apply_redirect(ufilename, uargv, filename, uid, true, mgr_ok,
				      kp_default_sctx(uid)))
			return kp_orig_execve(regs);
		goto passthrough;
	}

	/* SUPERCMD (/system/bin/truncate): the manager builds its root shell as
	 * "truncate <key> -Z <sctx>", and shell users run "truncate su". Both the
	 * manager and any su-allowed uid (e.g. shell 2000) may use it. Without
	 * this the exec falls through to the real truncate ("Needs -s") and apd
	 * install fails every boot. */
	if ((su_ok || mgr_ok) && strcmp(filename, SUPERCMD) == 0) {
		sctx = kp_get_supercmd_sctx_argv(uargv);
		if (!sctx)
			sctx = kp_default_sctx(uid);
		if (kp_apply_redirect(ufilename, uargv, filename, uid, false, mgr_ok, sctx))
			return kp_orig_execve(regs);
		goto passthrough;
	}

passthrough:
	if (kp_orig_execve)
		return kp_orig_execve(regs);
	return -ENOSYS;
}
#else /* arm32: sys_call_table entries take the raw arguments (r0..r3) */
/*
 * arm32 counterpart. CONFIG_ARCH_HAS_SYSCALL_WRAPPER is off on this kernel, so
 * sys_call_table[__NR_execve] is SyS_execve(filename, argv, envp) as declared
 * in include/linux/syscalls.h, with the user arguments still in r0/r1/r2 -- not
 * a pointer to struct pt_regs. Reading r0 as a pt_regs pointer is what rebooted
 * the device on the first C1 test, so this handler must take the four raw words.
 *
 * Everything else is shared with the arm64 handler: kp_apply_redirect() grants
 * the root cred, rewrites the caller's filename buffer to /system/bin/sh or
 * /data/adb/apd, and adjusts argv; we then replay the original execve with the
 * same user pointers (the memory they point at is what changed).
 */
static long kp_execve_handler(unsigned long a0, unsigned long a1, unsigned long a2,
			      unsigned long a3)
{
	uid_t uid = from_kuid(current_user_ns(), current_uid());
	char __user *ufilename = (char __user *)a0;
	char __user **uargv = (char __user **)a1;
	char filename[SU_PATH_MAX_LEN];
	long flen;
	bool su_ok, mgr_ok, is_su_bin;
	const char *su_path, *sctx;

	(void)a2; /* envp, passed through to the original execve untouched */
	(void)a3;

	if (ufilename && (kp_is_su_allow_uid(uid) || kp_is_manager_uid(uid))) {
		flen = strncpy_from_user(filename, ufilename, sizeof(filename));
		if (flen > 0)
			logki("execve uid=%u path=%s (su_path=%s)\n", uid, filename, kp_su_get_path());
		else
			logki("execve uid=%u path=<unreadable> (su_path=%s)\n", uid, kp_su_get_path());
	}

	mgr_ok = kp_is_manager_uid(uid);
	su_ok = kp_is_su_allow_uid(uid);
	if (!su_ok && !mgr_ok)
		goto passthrough;

	if (!ufilename)
		goto passthrough;
	flen = strncpy_from_user(filename, ufilename, sizeof(filename));
	if (flen <= 0)
		goto passthrough;

	su_path = kp_su_get_path();
	is_su_bin = strcmp(filename, su_path) == 0 ||
		    strcmp(filename, LEGACY_SU_PATH) == 0 ||
		    strcmp(filename, SU_PATH) == 0;
	if (!is_su_bin && (strcmp(filename, "su") == 0 || strcmp(filename, "kp") == 0))
		is_su_bin = true;
	if (is_su_bin) {
		if (kp_apply_redirect(ufilename, uargv, filename, uid, true, mgr_ok,
				      kp_default_sctx(uid)))
			return kp_orig_execve(a0, a1, a2, a3);
		goto passthrough;
	}

	if ((su_ok || mgr_ok) && strcmp(filename, SUPERCMD) == 0) {
		sctx = kp_get_supercmd_sctx_argv(uargv);
		if (!sctx)
			sctx = kp_default_sctx(uid);
		if (kp_apply_redirect(ufilename, uargv, filename, uid, false, mgr_ok, sctx))
			return kp_orig_execve(a0, a1, a2, a3);
		goto passthrough;
	}

passthrough:
	if (kp_orig_execve)
		return kp_orig_execve(a0, a1, a2, a3);
	return -ENOSYS;
}
#endif

/* ---- getname_flags path-probe redirect -------------------------------- */

static void kp_after_getname_flags(hook_fargs4_t *args, void *udata)
{
	struct filename *fn = (struct filename *)args->ret;
	const char *sh_path = SH_PATH;
	const char *su_path;
	size_t sh_len, su_len;

	if (IS_ERR_OR_NULL(fn))
		return;

	{
		uid_t uid = from_kuid(current_user_ns(), current_uid());
		if (!kp_is_su_allow_uid(uid) && !kp_is_manager_uid(uid))
			return;
	}

	su_path = kp_su_get_path();
	if (!fn->name || strcmp(fn->name, su_path))
		return;

	sh_len = strlen(sh_path);
	su_len = strlen(su_path);

	if (sh_len <= su_len) {
		/* New name fits in existing buffer. */
		strscpy((char *)fn->name, sh_path, su_len + 1);
		return;
	}

	/* sh_path is longer: allocate a fresh filename object. */
	{
		typeof(&getname_kernel) kp_getname;
		typeof(&putname) kp_putname;

		kp_getname = (typeof(kp_getname))kallsyms_lookup_name("getname_kernel");
		kp_putname = (typeof(kp_putname))kallsyms_lookup_name("putname");
		if (kp_getname && kp_putname) {
			struct filename *nf = kp_getname(sh_path);
			if (!IS_ERR_OR_NULL(nf)) {
				kp_putname(fn);
				args->ret = (unsigned long)nf;
			}
		}
	}
}

static int kp_hook_getname_flags(void)
{
	unsigned long addr;

	addr = kallsyms_lookup_name("__original_getname_flags");
	if (!addr)
		addr = kallsyms_lookup_name("getname_flags");
	if (!addr) {
		logki("sucompat: getname_flags not found, path-probe unavailable\n");
		return -ENOENT;
	}
	logki("sucompat: getname_flags at %px\n", (void *)addr);
	kp_getname_flags_addr = addr;
	/* The prepare-only diagnostic lives in hook_wrap() itself (kernel/base/hook.c), so
	 * the normal call is used for every build; see KP_LKM_HOOK_PREPARE_ONLY there. */
	return hook_wrap3((void *)addr, 0, kp_after_getname_flags, 0);
}

/* Default SELinux context */
static const char *kp_default_sctx(uid_t uid)
{
	static char sctx[SUPERCALL_SCONTEXT_LEN];
	struct su_profile profile;

	if (kp_su_allow_uid_profile(uid, &profile) == 0 && profile.scontext[0]) {
		strscpy(sctx, profile.scontext, sizeof(sctx));
		return sctx;
	}
	return ALL_ALLOW_SCONTEXT_MAGISK;
}

int kp_sucompat_hook_init(void)
{
	int rc = 0;

	/*
	 * Both architectures install the execve hook now. arm64 supplies a pt_regs
	 * handler, arm32 the raw-argument one above; kp_syscall_hook() only writes
	 * sys_call_table[__NR_execve], which is the same mechanism already proven
	 * on this kernel by the supercall slot.
	 *
	 * arm32 keeps going if the write fails: the supercall path (apd su-test,
	 * the manager's libkpatch fallback) still works without sucompat, so a
	 * failed execve patch must not unload the whole module. arm64 keeps the
	 * original fail-hard behaviour.
	 */
	rc = kp_syscall_hook(KP_EXECVE_NR, kp_execve_handler, &kp_orig_execve);
	if (rc) {
#if defined(__arm__) && !defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER)
		logkw("sucompat: execve hook FAILED: %d (su falls back to the supercall path)\n", rc);
#else
		return rc;
#endif
	} else {
		logki("sucompat: execve hook installed (su path %s -> %s)\n", kp_su_get_path(), KP_SH_PATH);
	}

	rc = kp_hook_getname_flags();
	if (rc)
		/*
		 * logkw, not logkfd: this is the path-probe hook, i.e. the part that answers
		 * "which su" with ENOENT for untrusted uids. It is allowed to fail without
		 * failing the load -- the execve hook above already gives working su -- but a
		 * silent failure would show up later as "the probe does not work" with nothing
		 * in the log. On arm32 this hook is also the one that goes through the
		 * instruction relocator on getname_flags, so it is the most likely to differ
		 * from arm64.
		 */
		logkw("sucompat: getname_flags hook FAILED: %d (su still works, path probe does not)\n", rc);
	else
		logki("sucompat: getname_flags hook installed\n");
	return 0;
}

void kp_sucompat_hook_exit(void)
{
	kp_syscall_unhook(KP_EXECVE_NR, kp_orig_execve);
	kp_orig_execve = NULL;
	if (kp_getname_flags_addr) {
		/* Installed as hook_wrap3(addr, 0, kp_after_getname_flags, 0); pass the
		 * same (before, after) pair to unwrap so the chain item matches. */
		hook_unwrap((void *)kp_getname_flags_addr, 0, kp_after_getname_flags);
		kp_getname_flags_addr = 0;
	}
}
