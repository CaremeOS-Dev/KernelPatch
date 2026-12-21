/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * sys_call_table locator + entry patch/restore. KP reuses syscall 45
 * (truncate) as the supercall channel (see user/uapi/scdefs.h: __NR_supercall).
 * We overwrite sys_call_table[45] with our handler and save the original so
 * non-supercall truncate calls pass through unchanged.
 */
#ifndef _KP_LKM_SYSCALL_TABLE_H_
#define _KP_LKM_SYSCALL_TABLE_H_
#include <linux/ptrace.h>
#include <linux/types.h>

/*
 * What a sys_call_table entry looks like depends on CONFIG_ARCH_HAS_SYSCALL_WRAPPER.
 *
 *   arm64 (wrapper on): the entry takes `const struct pt_regs *`, and the wrapper pulls
 *                       the arguments out of it.
 *   arm32 (wrapper off): there is no wrapper -- include/linux/syscalls.h declares the
 *                       sys_* functions with their real argument types, and the SWI
 *                       vector jumps to them with the user's r0..r3 still in place.
 *
 * Getting this wrong is not a subtle bug: on arm32 the first "argument" is a user
 * pointer, so a handler written for arm64 dereferences it as a struct pt_regs and the
 * device reboots the first time the hook is called. That is exactly what happened on the
 * first C1 test of this port.
 *
 * arm32 entries therefore take the first four syscall arguments directly. KernelPatch's
 * supercall protocol only needs a0..a3, so a fixed four-argument form is enough here.
 */
#if defined(__arm__) && !defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER)
typedef long (*kp_syscall_fn_t)(unsigned long, unsigned long, unsigned long, unsigned long);
#else
typedef long (*kp_syscall_fn_t)(const struct pt_regs *regs);
#endif

/* Resolve sys_call_table. Returns 0 on success. */
int kp_syscall_table_init(void);

/* Patch sys_call_table[nr] with @fn, store the original in *@orig. */
int kp_syscall_hook(int nr, kp_syscall_fn_t fn, kp_syscall_fn_t *orig);

/* Restore sys_call_table[nr] to @orig. */
void kp_syscall_unhook(int nr, kp_syscall_fn_t orig);

/* Resolved table address (NULL until kp_syscall_table_init succeeds). */
extern kp_syscall_fn_t *kp_sys_call_table;

#endif /* _KP_LKM_SYSCALL_TABLE_H_ */
