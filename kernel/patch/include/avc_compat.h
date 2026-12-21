/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_AVC_COMPAT_H_
#define _KP_AVC_COMPAT_H_

#include <stdint.h>

/* avc_denied() and slow_avc_audit() come in several ABIs:
 *   state, ssid, tsid, tclass, requested, driver, xperm, flags, avd
 *   ssid, tsid, tclass, requested, driver, xperm, flags, avd
 *   ssid, tsid, tclass, requested, driver, base_perm, xperm, flags, avd
 *
 * The hook replacements are declared with the nine-argument form.  When the
 * kernel uses the state-less eight-argument ABI the caller's arguments land
 * one slot to the right:
 *
 *   replacement arg       9-arg caller   8-arg caller
 *   arg0                  state          ssid
 *   arg1                  ssid           tsid
 *   arg7                  flags          avd
 *   arg8                  avd            stack garbage beyond the arguments
 *
 * Tell the two apart by whether arg0 is a kernel pointer: selinux_state lives
 * in kernel memory while a SID is a small integer.  On 64-bit kernels a kernel
 * pointer is always above 0xffffffff; on 32-bit ARM pointers fit in 32 bits, so
 * they are recognised by the kernel address range instead (PAGE_OFFSET is at
 * least 1 GiB on every 32-bit ARM memory split, and SIDs are never near it).
 * Comparing arg7 against 0xffffffff as the 64-bit test did can never match a
 * 32-bit ARM pointer, which would hand the uninitialised ninth argument to the
 * caller as the av_decision pointer.  The state-less nine-argument form has a
 * small flags word in arg7, so it still resolves to arg8 there too.
 */
static inline int kp_avc_arg_is_kptr(uintptr_t addr)
{
#if defined(__LP64__) || defined(_LP64)
    return addr > 0xffffffffUL;
#else
    return addr >= 0x40000000UL;
#endif
}

/* The ssid of a nine-argument (arg0 = state, arg1 = ssid) or state-less
 * (arg0 = ssid) avc_denied()/slow_avc_audit() call. */
static inline uint32_t kp_avc_denied_ssid(void *arg0, void *arg1)
{
    if (kp_avc_arg_is_kptr((uintptr_t)arg0)) return (uint32_t)(uintptr_t)arg1;
    return (uint32_t)(uintptr_t)arg0;
}

/* The av_decision to rewrite when allowing: arg7 in the state-less ABI,
 * arg8 in the nine-argument ones. */
static inline void *kp_avc_denied_avd(void *arg0, void *arg7, void *arg8)
{
    if (!kp_avc_arg_is_kptr((uintptr_t)arg0) && kp_avc_arg_is_kptr((uintptr_t)arg7)) return arg7;
    return arg8;
}

#endif
