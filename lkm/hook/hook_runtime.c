// SPDX-License-Identifier: GPL-2.0-or-later
/* LKM backends required by kernel/base/hook.c. */
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <asm/barrier.h>
#include <asm/cacheflush.h>
#include <asm/barrier.h>
#include <linux/stop_machine.h>
#include <linux/smp.h>

#include "../include/kp_lkm.h"
#include "hook_runtime.h"
#include <hook.h>

#ifdef KP_LKM_HOOK_PREPARE_ONLY
/* Exposed so the sucompat path can run prepare without installing (diagnostic build). */
hook_err_t kp_hook_prepare_only(void *func, int argno);
#endif
#include "../infra/patch_memory.h"
#include "../infra/symbol_resolver.h"

struct kp_hook_mem {
	struct list_head list;
	uintptr_t origin;
	enum hook_type type;
	void *region;
	size_t region_size;
	union {
		hook_t hook;
		hook_chain_t chain;
		fp_hook_chain_t fp_chain;
	} *payload;
};

/* Lockless range table for CFI-bypass queries (report_cfi_failure /
 * __cfi_slowpath may run in atomic/exception context where mutex_lock is
 * illegal). Writers are serialized by kp_hook_lock. */
#define KP_HOOK_CFI_MAX_RANGES 64

struct kp_hook_cfi_range {
	unsigned long start;
	unsigned long end;
};

static struct kp_hook_cfi_range kp_hook_cfi_ranges[KP_HOOK_CFI_MAX_RANGES];

static void kp_hook_cfi_register_locked(unsigned long start, size_t size)
{
	int i;

	for (i = 0; i < KP_HOOK_CFI_MAX_RANGES; i++) {
		if (!kp_hook_cfi_ranges[i].start) {
			WRITE_ONCE(kp_hook_cfi_ranges[i].end, start + size);
			smp_wmb();
			WRITE_ONCE(kp_hook_cfi_ranges[i].start, start);
			return;
		}
	}
}

static void kp_hook_cfi_unregister_locked(unsigned long start)
{
	int i;

	for (i = 0; i < KP_HOOK_CFI_MAX_RANGES; i++) {
		if (kp_hook_cfi_ranges[i].start == start) {
			WRITE_ONCE(kp_hook_cfi_ranges[i].start, 0);
			smp_wmb();
			WRITE_ONCE(kp_hook_cfi_ranges[i].end, 0);
			return;
		}
	}
}

__attribute__((no_sanitize("cfi")))
bool kp_hook_cfi_allowed_addr(unsigned long addr)
{
	int i;

	for (i = 0; i < KP_HOOK_CFI_MAX_RANGES; i++) {
		unsigned long start = READ_ONCE(kp_hook_cfi_ranges[i].start);
		unsigned long end;

		if (!start)
			continue;
		smp_rmb();
		end = READ_ONCE(kp_hook_cfi_ranges[i].end);
		if (addr >= start && addr < end)
			return true;
	}
	return false;
}

static LIST_HEAD(kp_hook_mems);
static DEFINE_MUTEX(kp_hook_lock);
/* Executable-memory allocators. module_alloc exists through 6.10 (__weak in
 * 6.6); 6.11+ replaced it with execmem_alloc() (EXECMEM_MODULE_TEXT).
 * vmalloc is the universal last resort (still needs set_memory_x to be
 * executable on arm64). On 6.11+ the execmem typedef must use the kernel's
 * enum execmem_type so the kCFI type-hash at the indirect call matches. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
#include <linux/execmem.h>
static void *(*kp_hook_execmem_alloc)(enum execmem_type type, size_t size);
static void (*kp_hook_execmem_free)(void *ptr);
#else
static void *(*kp_hook_execmem_alloc)(int type, size_t size);
static void (*kp_hook_execmem_free)(void *ptr);
#endif
static void *(*kp_hook_module_alloc)(unsigned long size);
static void (*kp_hook_module_memfree)(void *region);
static void (*kp_hook_flush_icache_all)(void);
/* stop_machine() is what serialises a code patch against the other CPUs; kpimg uses it
 * for exactly this and it is required here because getname_flags runs on every core. */
static int (*kp_hook_stop_machine)(int (*fn)(void *), void *data, struct cpumask *cpus);
static int (*kp_hook_set_memory_x)(unsigned long addr, int numpages);

/* noinline: these are raw resolved function pointers; if inlined into a
 * CFI-instrumented caller, the compiler emits a kCFI type-hash load of
 * [fnptr - 4] that dereferences NULL when the allocator is absent (6.10+ has
 * no module_alloc) and panics. no_sanitize keeps the indirect calls unchecked. */
__attribute__((no_sanitize("cfi"), __noinline__))
static void *kp_hook_exec_alloc(unsigned long size)
{
	void *p = NULL;
	unsigned long pages = (size + PAGE_SIZE - 1) >> PAGE_SHIFT;

	if (kp_hook_module_alloc)
		p = kp_hook_module_alloc(size);
	else if (kp_hook_execmem_alloc)
		p = kp_hook_execmem_alloc(0 /* EXECMEM_MODULE_TEXT */, size);
	else
		p = vmalloc(size);
	/* GKI module_alloc returns PAGE_KERNEL (PXN set, NX); vmalloc too. Hook
	 * trampolines live here and must be executable. */
	if (p && kp_hook_set_memory_x)
		kp_hook_set_memory_x((unsigned long)p, pages);
	return p;
}

__attribute__((no_sanitize("cfi"), __noinline__))
static void kp_hook_exec_free(void *region)
{
	if (kp_hook_module_memfree)
		kp_hook_module_memfree(region);
	else if (kp_hook_execmem_free)
		kp_hook_execmem_free(region);
	else
		vfree(region);
}

__attribute__((no_sanitize("cfi")))
static void kp_hook_flush_all(void)
{
#if defined(__arm__)
	/*
	 * Resolving the symbol `flush_icache_all` is useless on this kernel: it is absent
	 * from kallsyms, so the old code took the NULL branch and never invalidated
	 * anything. asm/cacheflush.h provides __flush_icache_all() inline for arm32, which
	 * is exactly the IC IALLU this needs and cannot fail to resolve.
	 */
	__flush_icache_all();
#else
	if (kp_hook_flush_icache_all)
		kp_hook_flush_icache_all();
#endif
}

int kp_hook_runtime_init(void)
{
	kp_hook_module_alloc = (void *)kp_resolve_symbol("module_alloc");
	kp_hook_module_memfree = (void *)kp_resolve_symbol("module_memfree");
	kp_hook_execmem_alloc = (void *)kp_resolve_symbol("execmem_alloc");
	kp_hook_execmem_free = (void *)kp_resolve_symbol("execmem_free");
	kp_hook_flush_icache_all = (void *)kp_resolve_symbol("flush_icache_all");
	kp_hook_set_memory_x = (int (*)(unsigned long, int))kp_resolve_symbol("set_memory_x");
	kp_hook_stop_machine = (void *)kp_resolve_symbol("stop_machine");
	if (!kp_hook_stop_machine)
		logkw("stop_machine unresolved; inline hooks will not be CPU-serialised\n");
	if (!kp_hook_module_alloc)
		logkw("module_alloc not found; using execmem_alloc/vmalloc for hook memory\n");
	if (!kp_hook_set_memory_x && !kp_hook_execmem_alloc) {
		logke("no executable-memory path (set_memory_x/execmem_alloc missing)\n");
		return -ENOSYS;
	}
	logki("KPM hook runtime ready (module_alloc=%px execmem_alloc=%px set_memory_x=%px)\n",
	      kp_hook_module_alloc, kp_hook_execmem_alloc, kp_hook_set_memory_x);
	return 0;
}

void *hook_mem_zalloc(uintptr_t origin, enum hook_type type)
{
	struct kp_hook_mem *mem;
	size_t size, alloc_size;

	switch (type) {
	case INLINE:
		size = sizeof(hook_t);
		break;
	case INLINE_CHAIN:
		size = sizeof(hook_chain_t);
		break;
	case FUNCTION_POINTER_CHAIN:
		size = sizeof(fp_hook_chain_t);
		break;
	default:
		return NULL;
	}

	mem = kzalloc(sizeof(*mem), GFP_KERNEL);
	if (!mem)
		return NULL;
	alloc_size = PAGE_ALIGN(size);
	mem->region = kp_hook_exec_alloc(alloc_size);
	if (!mem->region) {
		kfree(mem);
		return NULL;
	}
	memset(mem->region, 0, alloc_size);
	mem->region_size = alloc_size;
	mem->payload = mem->region;
	mem->origin = origin;
	mem->type = type;
	mutex_lock(&kp_hook_lock);
	kp_hook_cfi_register_locked((unsigned long)mem->region, alloc_size);
	list_add_tail(&mem->list, &kp_hook_mems);
	mutex_unlock(&kp_hook_lock);
	return mem->payload;
}

void *hook_get_mem_from_origin(uint64_t origin)
{
	struct kp_hook_mem *mem;
	void *result = NULL;

	mutex_lock(&kp_hook_lock);
	list_for_each_entry(mem, &kp_hook_mems, list) {
		if (mem->origin == origin) {
			result = mem->payload;
			break;
		}
	}
	mutex_unlock(&kp_hook_lock);
	return result;
}

void hook_mem_free(void *payload)
{
	struct kp_hook_mem *mem, *tmp;

	mutex_lock(&kp_hook_lock);
	list_for_each_entry_safe(mem, tmp, &kp_hook_mems, list) {
		if (mem->payload == payload) {
			kp_hook_cfi_unregister_locked((unsigned long)mem->region);
			list_del(&mem->list);
			mutex_unlock(&kp_hook_lock);
			kp_hook_exec_free(mem->region);
			kfree(mem);
			return;
		}
	}
	mutex_unlock(&kp_hook_lock);
}

#ifdef KP_LKM_HOOK_PREPARE_ONLY
/*
 * Diagnostic build: run exactly the steps hook_wrap() runs up to (but not including)
 * hook_chain_install(), then free everything.
 *
 * It exists to locate the C2 crash without a panic backtrace (this kernel has no
 * CONFIG_PSTORE and no last_kmsg, so nothing survives the reboot). The steps that could
 * fail are the executable-memory allocation and the instruction relocation; this build
 * exercises both and logs the original and relocated instruction words, while never
 * patching live code -- so it cannot crash the way a bad trampoline does.
 */
hook_err_t kp_hook_prepare_only(void *func, int argno)
{
	uint64_t faddr = (uint64_t)func;
	/* arm32 has no PAC and no kCFI veneers, so the entry point is the address itself
	 * (hook.c uses branch_func_addr() only to strip the arm64 PAC/veneer prefix). */
	uint64_t origin = faddr;
	hook_chain_t *chain;
	hook_t *hook;
	hook_err_t err;
	int i;

	chain = (hook_chain_t *)hook_mem_zalloc(origin, INLINE_CHAIN);
	if (!chain) {
		logke("PREPARE-ONLY: hook_mem_zalloc failed\n");
		return -HOOK_NO_MEM;
	}
	chain->chain_items_max = 0;
	hook = &chain->hook;
	hook->func_addr = faddr;
	hook->origin_addr = origin;
	hook->replace_addr = (uint64_t)chain->transit;
	hook->relo_addr = (uint64_t)hook->relo_insts;

	err = hook_prepare(hook);
	logki("PREPARE-ONLY: origin=0x%llx tramp=%d relo=%d err=%d\n", origin,
	      hook->tramp_insts_num, hook->relo_insts_num, err);
	for (i = 0; i < hook->tramp_insts_num && i < 8; i++)
		logki("PREPARE-ONLY: orig[%d] = 0x%08x\n", i, hook->origin_insts[i]);
	for (i = 0; i < hook->relo_insts_num && i < 12; i++)
		logki("PREPARE-ONLY: relo[%d] = 0x%08x\n", i, hook->relo_insts[i]);
	logki("PREPARE-ONLY: NOT installing (argno would be %d)\n", argno);

	hook_mem_free(chain);
	return err;
}
#endif /* KP_LKM_HOOK_PREPARE_ONLY */

/* Apply the patch right now, on the calling CPU. Only ever run from the stop_machine
 * callback (or as a fallback when stop_machine is unavailable). */
static int kp_hotpatch_direct(void *addrs[], uint32_t values[], int count)
{
	int i, start, rc;

	for (start = 0; start < count; start = i) {
		for (i = start + 1; i < count; i++) {
			if ((char *)addrs[i] != (char *)addrs[start] +
						 (i - start) * sizeof(values[0]))
				break;
		}
		rc = kp_patch_text(addrs[start], &values[start],
				   (i - start) * sizeof(values[0]),
				   KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE);
		if (rc)
			return rc;
	}
	return 0;
}

/*
 * stop_machine() callback: every CPU runs this with interrupts disabled, so no core can
 * be executing the bytes being patched. Exactly one CPU does the work; the others spin
 * until it reports done, then return. This is what kpimg's hotpatch() does, and what
 * patching a hot function like getname_flags requires.
 */
struct kp_hotpatch_state {
	void **addrs;
	uint32_t *values;
	int count;
	atomic_t state; /* -1: nobody started, cpu: in progress, -2: finished */
	int ret;
};

static int kp_hotpatch_cb(void *arg)
{
	struct kp_hotpatch_state *st = (struct kp_hotpatch_state *)arg;

	if (atomic_cmpxchg(&st->state, -1, raw_smp_processor_id()) == -1) {
		st->ret = kp_hotpatch_direct(st->addrs, st->values, st->count);
		kp_hook_flush_all();
		atomic_set(&st->state, -2);
	} else {
		while (atomic_read(&st->state) != -2)
			cpu_relax();
	}
	return 0;
}

int hotpatch(void *addrs[], uint32_t values[], int count)
{
	struct kp_hotpatch_state st;
	int rc;

	if (!count)
		return 0;

	if (!kp_hook_stop_machine) {
		/*
		 * Loud on purpose: without stop_machine the patch races every other core that
		 * is executing the target function, and the failure mode is a reboot with no
		 * message.
		 */
		logkw("hotpatch: stop_machine unresolved; patching live code WITHOUT parking "
		      "other CPUs (%d word(s))\n", count);
		rc = kp_hotpatch_direct(addrs, values, count);
		kp_hook_flush_all();
		return rc;
	}

	st.addrs = addrs;
	st.values = values;
	st.count = count;
	st.ret = 0;
	atomic_set(&st.state, -1);

	rc = kp_hook_stop_machine(kp_hotpatch_cb, &st, NULL);
	if (rc) {
		logke("hotpatch: stop_machine failed: %d\n", rc);
		return rc;
	}
	return st.ret;
}

void flush_icache_all(void)
{
	kp_hook_flush_all();
}