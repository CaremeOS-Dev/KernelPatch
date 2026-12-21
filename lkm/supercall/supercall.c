// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * The syscall at __NR_supercall is repurposed as the KP supercall channel
 * (kernel/patch/include/uapi/scdefs.h). Authentication is manager-based: the
 * caller's uid must match the trusted APatch manager appid. Anything else passes
 * through to the original syscall unchanged.
 *
 * That number is arch-dependent and must not be hardcoded here:
 *
 *   arm64  45  (__NR3264_truncate -- unused by 64-bit userspace)
 *   arm32  394 (pkey_mprotect, i.e. sys_ni_syscall on ARM since there are no
 *              protection keys). 45 on arm32 is sys_brk, which every userspace
 *              allocator hits, so hooking it would break the device.
 *
 * Taking the value from scdefs.h keeps this file, the image patch (kpimg) and the
 * manager's own userspace wrapper on the same slot.
 */
#include "supercall.h"
#include "dispatch.h"

#include <linux/cred.h>
#include <linux/ptrace.h>
#include <linux/syscalls.h>
#include <linux/user_namespace.h>
#include "scdefs.h"

#include "../include/kp_lkm.h"
#include "../infra/syscall_table.h"
#include "../manager/manager.h"
#include "sucompat.h"

/* scdefs.h defines __NR_supercall per architecture; using it instead of a literal
 * is what keeps arm32 off sys_brk. */
#define KP_SUPERCALL_NR __NR_supercall

static kp_syscall_fn_t kp_orig_truncate;

/*
 * The handler has to match what the table entry looks like on this architecture; see
 * kp_syscall_fn_t in infra/syscall_table.h for why. Parametrising it keeps one body:
 *
 *   arm64: long h(const struct pt_regs *)     -> arguments come from regs->regs[]
 *   arm32: long h(a0, a1, a2, a3)             -> the SWI vector leaves them in r0..r3
 *
 * KP only ever needs a0..a3 for the supercall channel, so the four-argument arm32 form
 * loses nothing.
 */
#if defined(__arm__) && !defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER)

#define KP_SC_ARG(i) kp_sc_args[i]
/* Forward the original syscall with the arguments it was entered with. */
#define KP_SC_PASSTHRU kp_sc_a0, kp_sc_a1, kp_sc_a2, kp_sc_a3
#define KP_SC_DECL                                                                    \
	unsigned long kp_sc_a0, unsigned long kp_sc_a1, unsigned long kp_sc_a2,         \
		unsigned long kp_sc_a3
#define KP_SC_BIND                                                                    \
	unsigned long kp_sc_args[4] = { kp_sc_a0, kp_sc_a1, kp_sc_a2, kp_sc_a3 }

static long kp_supercall_handler(KP_SC_DECL)
{
	KP_SC_BIND;
#else

#define KP_SC_ARG(i) KP_REGS(kp_sc_regs)[i]
#define KP_SC_PASSTHRU kp_sc_regs
#define KP_SC_DECL const struct pt_regs *kp_sc_regs
#define KP_SC_BIND

static long kp_supercall_handler(KP_SC_DECL)
{
#endif
	uid_t uid = from_kuid(current_user_ns(), current_uid());

	/* The manager may grant/revoke allowlist entries; an already-allowed uid
	 * may use the SU supercalls. Anything else is a plain truncate() call. */
	if (!kp_is_manager_uid(uid) && !kp_is_su_allow_uid(uid)) {
		/*
		 * logkw, not logkd: this line is the ONLY way to tell the two meanings of
		 * the -ENOSYS a caller sees apart. When an unauthorised uid arrives the
		 * handler passes the call through to the original syscall, and on the slot
		 * armv7 uses (pkey_mprotect -> sys_ni_syscall) that answers -ENOSYS --
		 * identical to "no hook installed at all". On the device dmesg is a stub,
		 * so a message that is compiled out (logkd -> pr_debug) leaves the two
		 * cases indistinguishable.
		 *
		 * Safe at pr_info: the hook sits on a syscall slot nothing calls, so this
		 * only fires when something deliberately probes the supercall channel.
		 */
		logkw("supercall: uid %u not authorized (manager?%d allow?%d)\n", uid,
		      kp_is_manager_uid(uid), kp_is_su_allow_uid(uid));
		if (kp_orig_truncate)
			return kp_orig_truncate(KP_SC_PASSTHRU);
		return -ENOSYS;
	}

	long ver_xx_cmd = (long)KP_SC_ARG(1);
	long cmd = ver_xx_cmd & 0xFFFF;
	if (cmd < SUPERCALL_HELLO || cmd > SUPERCALL_MAX) {
		logkw("bad supercall cmd 0x%lx\n", cmd);
		return kp_orig_truncate ? kp_orig_truncate(KP_SC_PASSTHRU) : -EINVAL;
	}

	return kp_handle_supercall(cmd, KP_SC_ARG(2), KP_SC_ARG(3), 0, 0);
}

int kp_supercall_install(void)
{
	int rc = kp_syscall_hook(KP_SUPERCALL_NR, kp_supercall_handler, &kp_orig_truncate);
	if (rc)
		return rc;
	logki("supercall installed on syscall %d\n", KP_SUPERCALL_NR);
	return 0;
}

void kp_supercall_uninstall(void)
{
	kp_syscall_unhook(KP_SUPERCALL_NR, kp_orig_truncate);
	kp_orig_truncate = NULL;
}
