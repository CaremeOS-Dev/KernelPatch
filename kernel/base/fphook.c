/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include <hook.h>
#include <cache.h>
#include <symbol.h>
#include <pgtable.h>
#include <hotpatch.h>
#include "hmem.h"

// transit0
typedef kp_transit_ret_t (*transit0_func_t)();

#define current_fp_hook_chain() ({ \
    uintptr_t chain_va; \
    asm volatile("mov %0, " KP_CHAIN_REG : "=r"(chain_va)); \
    (fp_hook_chain_t *)chain_va; \
})

kp_transit_ret_t __attribute__((section(".fp.transit0.text"))) __attribute__((__noinline__)) _fp_transit0()
{
    fp_hook_chain_t *hook_chain = current_fp_hook_chain();
    if (!hook_chain) return 0;
    hook_fargs0_t fargs;
    fargs.skip_origin = 0;
    fargs.chain = hook_chain;
    for (int32_t i = 0; i < hook_chain->chain_items_max; i++) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain0_callback func = hook_chain->befores[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    if (!fargs.skip_origin) {
        transit0_func_t origin_func = (transit0_func_t)hook_chain->hook.origin_fp;
        fargs.ret = origin_func();
    }
    for (int32_t i = hook_chain->chain_items_max - 1; i >= 0; i--) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain0_callback func = hook_chain->afters[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    return (kp_transit_ret_t)fargs.ret;
}
extern void _fp_transit0_end();

// transit4
typedef kp_transit_ret_t (*transit4_func_t)(kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t);

kp_transit_ret_t __attribute__((section(".fp.transit4.text"))) __attribute__((__noinline__))
_fp_transit4(kp_transit_arg_t arg0, kp_transit_arg_t arg1, kp_transit_arg_t arg2, kp_transit_arg_t arg3)
{
    fp_hook_chain_t *hook_chain = current_fp_hook_chain();
    if (!hook_chain) return 0;
    hook_fargs4_t fargs;
    fargs.skip_origin = 0;
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.chain = hook_chain;
    for (int32_t i = 0; i < hook_chain->chain_items_max; i++) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain4_callback func = hook_chain->befores[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    if (!fargs.skip_origin) {
        transit4_func_t origin_func = (transit4_func_t)hook_chain->hook.origin_fp;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3);
    }
    for (int32_t i = hook_chain->chain_items_max - 1; i >= 0; i--) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain4_callback func = hook_chain->afters[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    return (kp_transit_ret_t)fargs.ret;
}

extern void _fp_transit4_end();

// transit8:
typedef kp_transit_ret_t (*transit8_func_t)(kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t);

kp_transit_ret_t __attribute__((section(".fp.transit8.text"))) __attribute__((__noinline__))
_fp_transit8(kp_transit_arg_t arg0, kp_transit_arg_t arg1, kp_transit_arg_t arg2, kp_transit_arg_t arg3, kp_transit_arg_t arg4, kp_transit_arg_t arg5, kp_transit_arg_t arg6,
             kp_transit_arg_t arg7)
{
    fp_hook_chain_t *hook_chain = current_fp_hook_chain();
    if (!hook_chain) return 0;
    hook_fargs8_t fargs;
    fargs.skip_origin = 0;
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    fargs.chain = hook_chain;
    for (int32_t i = 0; i < hook_chain->chain_items_max; i++) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain8_callback func = hook_chain->befores[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    if (!fargs.skip_origin) {
        transit8_func_t origin_func = (transit8_func_t)hook_chain->hook.origin_fp;
        fargs.ret =
            origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6, fargs.arg7);
    }
    for (int32_t i = hook_chain->chain_items_max - 1; i >= 0; i--) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain8_callback func = hook_chain->afters[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    return (kp_transit_ret_t)fargs.ret;
}

extern void _fp_transit8_end();

// transit12:
typedef kp_transit_ret_t (*transit12_func_t)(kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t,
                                     kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t, kp_transit_arg_t);

kp_transit_ret_t __attribute__((section(".fp.transit12.text"))) __attribute__((__noinline__))
_fp_transit12(kp_transit_arg_t arg0, kp_transit_arg_t arg1, kp_transit_arg_t arg2, kp_transit_arg_t arg3, kp_transit_arg_t arg4, kp_transit_arg_t arg5, kp_transit_arg_t arg6,
              kp_transit_arg_t arg7, kp_transit_arg_t arg8, kp_transit_arg_t arg9, kp_transit_arg_t arg10, kp_transit_arg_t arg11)
{
    fp_hook_chain_t *hook_chain = current_fp_hook_chain();
    if (!hook_chain) return 0;
    hook_fargs12_t fargs;
    fargs.skip_origin = 0;
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    fargs.arg8 = arg8;
    fargs.arg9 = arg9;
    fargs.arg10 = arg10;
    fargs.arg11 = arg11;
    fargs.chain = hook_chain;
    for (int32_t i = 0; i < hook_chain->chain_items_max; i++) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain12_callback func = hook_chain->befores[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    if (!fargs.skip_origin) {
        transit12_func_t origin_func = (transit12_func_t)hook_chain->hook.origin_fp;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6,
                                fargs.arg7, fargs.arg8, fargs.arg9, fargs.arg10, fargs.arg11);
    }
    for (int32_t i = hook_chain->chain_items_max - 1; i >= 0; i--) {
        if (hook_chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain12_callback func = hook_chain->afters[i];
        if (func) func(&fargs, hook_chain->udata[i]);
    }
    return (kp_transit_ret_t)fargs.ret;
}

extern void _fp_transit12_end();

static hook_err_t hook_chain_prepare(uint32_t *transit, int32_t argno)
{
    uint64_t transit_start, transit_end;
    switch (argno) {
    case 0:
        transit_start = (uint64_t)_fp_transit0;
        transit_end = (uint64_t)_fp_transit0_end;
        break;
    case 1:
    case 2:
    case 3:
    case 4:
        transit_start = (uint64_t)_fp_transit4;
        transit_end = (uint64_t)_fp_transit4_end;
        break;
    case 5:
    case 6:
    case 7:
    case 8:
        transit_start = (uint64_t)_fp_transit8;
        transit_end = (uint64_t)_fp_transit8_end;
        break;
    default:
        transit_start = (uint64_t)_fp_transit12;
        transit_end = (uint64_t)_fp_transit12_end;
        break;
    }

    int32_t transit_num = (transit_end - transit_start) / 4;

    // todo: assert
    if (transit_num + 6 > TRANSIT_INST_NUM) return -HOOK_TRANSIT_NO_MEM;

    fp_hook_chain_t *chain = local_container_of(transit, fp_hook_chain_t, transit);
    kp_chain_transit_header(transit, chain);
    for (int i = 0; i < transit_num; i++) {
        transit[i + 6] = ((uint32_t *)transit_start)[i];
    }
    return HOOK_NO_ERR;
}

void fp_hook(uintptr_t fp_addr, void *replace, void **backup)
{
    *(uintptr_t *)backup = *(uintptr_t *)fp_addr;
    uintptr_t addrs[2];
    addrs[0] = fp_addr;
    addrs[1] = fp_addr + 4;
#if defined(CONFIG_ARM)
    /* ILP32: a function pointer is a single 32-bit word.  Patching fp_addr+4
     * as well (the arm64 8-byte slot) would write the high half of the pointer
     * -- 0 -- into the *following* table entry, e.g. sys_call_table[nr+1]. */
    hotpatch((void **)addrs, (uint32_t *)&replace, 1);
#else
    hotpatch((void **)addrs, (uint32_t *)&replace, 2);
#endif
}
KP_EXPORT_SYMBOL(fp_hook);

void fp_unhook(uintptr_t fp_addr, void *backup)
{
    uintptr_t addrs[2];
    addrs[0] = fp_addr;
    addrs[1] = fp_addr + 4;
#if defined(CONFIG_ARM)
    /* ILP32: a function pointer is a single 32-bit word.  Patching fp_addr+4
     * as well (the arm64 8-byte slot) would write the high half of the pointer
     * -- 0 -- into the *following* table entry, e.g. sys_call_table[nr+1]. */
    hotpatch((void **)addrs, (uint32_t *)&backup, 1);
#else
    hotpatch((void **)addrs, (uint32_t *)&backup, 2);
#endif
}
KP_EXPORT_SYMBOL(fp_unhook);

hook_err_t fp_hook_wrap(uintptr_t fp_addr, int32_t argno, void *before, void *after, void *udata)
{
    hook_err_t err = HOOK_NO_ERR;
    if (is_bad_address((void *)fp_addr)) return -HOOK_BAD_ADDRESS;
    fp_hook_chain_t *chain = hook_get_mem_from_origin(fp_addr);
    if (!chain) {
        chain = (fp_hook_chain_t *)hook_mem_zalloc(fp_addr, FUNCTION_POINTER_CHAIN);
        if (!chain) return -HOOK_NO_MEM;
        chain->hook.fp_addr = fp_addr;
        chain->hook.replace_addr = (uint64_t)chain->transit;
        err = hook_chain_prepare(chain->transit, argno);
        if (err) return err;
        flush_icache_all();
        fp_hook(chain->hook.fp_addr, (void *)chain->hook.replace_addr, (void **)&chain->hook.origin_fp);
    }

    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) return -HOOK_DUPLICATED;

        // todo: atomic or lock
        if (chain->states[i] == CHAIN_ITEM_STATE_EMPTY) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            dsb(ish);
            chain->udata[i] = udata;
            chain->befores[i] = before;
            chain->afters[i] = after;
            if (i + 1 > chain->chain_items_max) {
                chain->chain_items_max = i + 1;
            }
            dsb(ish);
            chain->states[i] = CHAIN_ITEM_STATE_READY;
            logkv("Wrap func pointer add: %llx, %llx, %llx successed\n", (unsigned long long)chain->hook.fp_addr,
                  (unsigned long long)(unsigned long)before, (unsigned long long)(unsigned long)after);
            return HOOK_NO_ERR;
        }
    }
    logkv("Wrap func pointer add: %llx, %llx, %llx failed\n", (unsigned long long)chain->hook.fp_addr,
          (unsigned long long)(unsigned long)before, (unsigned long long)(unsigned long)after);
    return -HOOK_CHAIN_FULL;
}
KP_EXPORT_SYMBOL(fp_hook_wrap);

void fp_hook_unwrap(uintptr_t fp_addr, void *before, void *after)
{
    if (is_bad_address((void *)fp_addr)) return;
    fp_hook_chain_t *chain = (fp_hook_chain_t *)hook_get_mem_from_origin(fp_addr);
    if (!chain) return;
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] == CHAIN_ITEM_STATE_READY)
            if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
                chain->states[i] = CHAIN_ITEM_STATE_BUSY;
                dsb(ish);
                chain->udata[i] = 0;
                chain->befores[i] = 0;
                chain->afters[i] = 0;
                dsb(ish);
                chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
                break;
            }
    }
    logkv("Wrap func pointer remove: %llx, %llx, %llx\n", (unsigned long long)chain->hook.fp_addr,
          (unsigned long long)(unsigned long)before, (unsigned long long)(unsigned long)after);

    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) return;
    }
    fp_unhook(chain->hook.fp_addr, (void *)chain->hook.origin_fp);
    // todo: unsafe
    hook_mem_free(chain);
    logkv("Unwrap func pointer: %llx, %llx, %llx\n", (unsigned long long)fp_addr,
          (unsigned long long)(unsigned long)before, (unsigned long long)(unsigned long)after);
}
KP_EXPORT_SYMBOL(fp_hook_unwrap);
