/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_LKM_LOG_H_
#define _KP_LKM_LOG_H_

#include <linux/printk.h>

/*
 * logkv is the hook engine's verbose channel, and it carries the only diagnostic that
 * matters when inline hooking fails on a new architecture:
 *
 *     "A32 relocate FAILED: unported/unverifiable instruction word %08x at VA %llx"
 *     "Hook func: %llx failed, err: %d"
 *
 * It used to map to pr_debug, which compiles to nothing unless DEBUG is defined -- so
 * the strings were not even in the .ko, and a failed hook install would have reported
 * an error code with no indication of which instruction or which address caused it.
 * Mapping it to pr_info keeps those messages (hook install/unhook runs a handful of
 * times per load, so it cannot flood the log).
 *
 * logkd stays on pr_debug on purpose: it sits in the supercall handler and would print
 * on every call.
 */
#ifndef logkv
#define logkv(fmt, ...) pr_info("kernelpatch-lkm: hook: " fmt, ##__VA_ARGS__)
#endif
#ifndef logkd
#define logkd(fmt, ...) pr_debug("kernelpatch-lkm: " fmt, ##__VA_ARGS__)
#endif
#ifndef logkfd
#define logkfd(fmt, ...) pr_debug("kernelpatch-lkm: %s: " fmt, __func__, ##__VA_ARGS__)
#endif
#ifndef logki
#define logki(fmt, ...) pr_info("kernelpatch-lkm: " fmt, ##__VA_ARGS__)
#endif
#ifndef logkfi
#define logkfi(fmt, ...) pr_info("kernelpatch-lkm: %s: " fmt, __func__, ##__VA_ARGS__)
#endif
#ifndef logkw
#define logkw(fmt, ...) pr_warn("kernelpatch-lkm: " fmt, ##__VA_ARGS__)
#endif
#ifndef logke
#define logke(fmt, ...) pr_err("kernelpatch-lkm: " fmt, ##__VA_ARGS__)
#endif
#ifndef logkfe
#define logkfe(fmt, ...) pr_err("kernelpatch-lkm: %s: " fmt, __func__, ##__VA_ARGS__)
#endif

#endif
