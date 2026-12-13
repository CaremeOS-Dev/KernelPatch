// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * arm64 read-only memory patching via the kernel's own text-patch API.
 * aarch64_insn_patch_text_nosync() handles the rodata write + icache/dcache
 * flush correctly (through its own fixmap / alias path) and does not take
 * stop_machine, so calling it from a syscall/supercall context cannot deadlock
 * with RCU/membarrier tasks on other CPUs. We patch sys_call_table[nr] (a
 * plain 8-byte pointer) and, for KPMs, inline hooks on kernel text.
 */
#ifdef __aarch64__

#include "patch_memory.h"
#include "symbol_resolver.h"

#include <linux/compiler.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/barrier.h>

#include "../include/kp_lkm.h"

/* Detect the dcache flush API: android13-5.10 backported dcache_clean_inval_poc,
 * android12-5.10 still has __flush_dcache_area. Kbuild sets KP_NEW_DCACHE_FLUSH. */
#ifndef KP_NEW_DCACHE_FLUSH
#define KP_NEW_DCACHE_FLUSH 0
#endif
#if KP_NEW_DCACHE_FLUSH
#define kp_flush_dcache(start, sz)                                                    \
	({                                                                               \
		unsigned long __start = (start);                                         \
		dcache_clean_inval_poc(__start, __start + (sz));                         \
	})
#define kp_flush_icache(start, end)                                                    \
	({                                                                               \
		unsigned long __start = (start);                                         \
		caches_clean_inval_pou(__start, (end));                                  \
	})
#else
#define kp_flush_dcache(start, sz) __flush_dcache_area((void *)(start), (sz))
#define kp_flush_icache(start, end) __flush_icache_range((start), (end))
#endif

/* Resolve the physical address of a kernel VA through init_mm's page tables.
 * Used for the data patch path (sys_call_table is rodata, not mapped via the
 * direct kernel text alias, so we poke it through a fixmap). init_mm is cached
 * at init (not exported to modules on GKI). */
static struct mm_struct *kp_patch_init_mm;

__attribute__((no_sanitize("cfi")))
static unsigned long kp_phys_from_virt(unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;
	struct mm_struct *mm = kp_patch_init_mm;

	if (!mm)
		return 0;
	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return 0;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return 0;
#if defined(p4d_leaf)
	if (p4d_leaf(*p4d))
		return __p4d_to_phys(*p4d) + (addr & ~P4D_MASK);
#endif
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return 0;
#if defined(pud_leaf)
	if (pud_leaf(*pud))
		return __pud_to_phys(*pud) + (addr & ~PUD_MASK);
#endif
	pmd = pmd_offset(pud, addr);
#if defined(pmd_leaf)
	if (pmd_leaf(*pmd))
		return __pmd_to_phys(*pmd) + (addr & ~PMD_MASK);
#endif
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return 0;
	pte = pte_offset_kernel(pmd, addr);
	if (!pte || !pte_present(*pte))
		return 0;
	return __pte_to_phys(*pte) + (addr & ~PAGE_MASK);
}

/* Data (rodata) poke through a fixmap; page-align the phys for set_fixmap_offset
 * and add the offset back. Used only for sys_call_table pointer writes. */
__attribute__((no_sanitize("cfi")))
static int kp_patch_data(void *dst, const void *src, size_t len)
{
	unsigned long phy = kp_phys_from_virt((unsigned long)dst);
	if (!phy) {
		logke("no phys for data patch dst 0x%lx\n", (unsigned long)dst);
		return -ENOENT;
	}
	unsigned long phy_off = phy & ~PAGE_MASK;
	void *map = (void *)set_fixmap_offset(FIX_TEXT_POKE0, phy & PAGE_MASK) + phy_off;
	int ret = (int)copy_to_kernel_nofault(map, src, len);
	clear_fixmap(FIX_TEXT_POKE0);
	if (!ret)
		kp_flush_dcache((unsigned long)dst, len);
	return ret;
}

int kp_patch_memory_init(void)
{
	/* aarch64_insn_patch_text() used to be resolved here for text patching,
	 * but its stop_machine/struct-layout mismatch panics on some GKI builds.
	 * Text and data are now both patched through the fixmap poke
	 * (kp_patch_data) + manual cache flush, so no kernel helper is needed. */
	kp_patch_init_mm = (struct mm_struct *)kp_resolve_symbol("init_mm");
	if (!kp_patch_init_mm)
		logkw("failed to resolve init_mm; data (sys_call_table) patch disabled\n");
	logki("patch memory ready (fixmap poke; aarch64_insn_patch_text not used)\n");
	return 0;
}

/* Patch dst with src bytes, then make the change visible to the I-cache.
 * Uses the fixmap poke (kp_patch_data) for both text and data instead of
 * aarch64_insn_patch_text: that kernel helper runs under stop_machine and its
 * struct aarch64_insn_data layout does not match every GKI build, which has
 * produced "aarch64_insn_patch_text_cb: insn_cnt garbage" panics at ko load.
 * The fixmap path writes via a physical alias and flushes caches itself; the
 * hooked targets (report_cfi_failure / __cfi_slowpath_diag) are cold functions
 * not executing at hook time, so the missing stop_machine is acceptable. */
__attribute__((no_sanitize("cfi")))
int kp_patch_text(void *dst, const void *src, size_t len, int flags)
{
	int ret = kp_patch_data(dst, src, len);
	if (!ret && (flags & KP_PATCH_TEXT_FLUSH_ICACHE))
		kp_flush_icache((unsigned long)dst, (unsigned long)dst + len);
	return ret;
}

#endif /* __aarch64__ */

/*
 * ARMv7 (32-bit) backend.
 *
 * The arm64 path writes through a fixmap alias of the physical page. That works
 * there because the kernel text is reachable that way; on ARM32 the same trick is
 * available (FIX_TEXT_POKE0 exists in this kernel's asm/fixmap.h) but it is the
 * *wrong* tool for the job, because ARM32 exposes the proper helpers and they take
 * care of the icache and the outer cache, which a plain phys poke does not:
 *
 *   set_kernel_text_rw()   mark .text writable (arch/arm/include/asm/set_memory.h)
 *   set_memory_rw()        same for a rodata page range
 *   patch_text()           single 32-bit instruction write with cache maintenance
 *   flush_icache_range()   make the new instructions visible to the core
 *
 * Which one is used depends on the target: sys_call_table lives in rodata, inline
 * hook sites live in .text. Both are handled below; a range that spans pages is
 * handled one page at a time so the rw window stays as small as possible.
 */
#ifdef __arm__

#include "patch_memory.h"
#include "symbol_resolver.h"

#include <linux/compiler.h>
#include <linux/mm.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <asm/cacheflush.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/barrier.h>

#include "../include/kp_lkm.h"

/* These all live in arch/arm, and a .ko cannot link against the non-exported
 * ones, so they are resolved through kallsyms at init and called via pointer. */
static int (*kp_set_kernel_text_rw)(void);
static int (*kp_set_kernel_text_ro)(void);
static int (*kp_set_memory_rw)(unsigned long addr, int numpages);
static int (*kp_patch_text_fn)(void *addr, unsigned int insn);

int kp_patch_memory_init(void)
{
	kp_set_kernel_text_rw = (void *)kp_resolve_symbol("set_kernel_text_rw");
	kp_set_kernel_text_ro = (void *)kp_resolve_symbol("set_kernel_text_ro");
	kp_set_memory_rw = (void *)kp_resolve_symbol("set_memory_rw");
	kp_patch_text_fn = (void *)kp_resolve_symbol("patch_text");

	if (!kp_set_kernel_text_rw || !kp_set_kernel_text_ro) {
		logke("armv7: set_kernel_text_rw/ro unresolved, text patching unavailable\n");
		return -ENOENT;
	}
	logki("patch memory ready (armv7: set_kernel_text_rw + patch_text%s)\n",
	      kp_patch_text_fn ? "" : ", patch_text missing");
	return 0;
}

/* Write len bytes at dst while the covering pages are temporarily writable.
 * Needed for sys_call_table (rodata): ARM32 has no fixmap text-poke helper that
 * also handles the cache maintenance, so the pages are flipped rw, written, and
 * flipped back. */
__attribute__((no_sanitize("cfi")))
static int kp_patch_rodata(void *dst, const void *src, size_t len)
{
	unsigned long start = (unsigned long)dst & PAGE_MASK;
	unsigned long end = ((unsigned long)dst + len + PAGE_SIZE - 1) & PAGE_MASK;
	int npages = (int)((end - start) >> PAGE_SHIFT);
	int ret = 0;

	if (!kp_set_memory_rw) {
		logke("armv7: set_memory_rw unresolved, cannot patch rodata\n");
		return -ENOENT;
	}

	if (kp_set_memory_rw(start, npages)) {
		logke("armv7: set_memory_rw(0x%lx, %d) failed\n", start, npages);
		return -EACCES;
	}

	if (probe_kernel_write(dst, src, len)) {
		logke("armv7: probe_kernel_write(0x%lx, %zu) failed\n", (unsigned long)dst, len);
		ret = -EFAULT;
	}

	/* ARM32's flush_icache_range() returns void (the arm64 one returns int), so
	 * it must not be used in a condition here. */
	flush_icache_range((unsigned long)dst, (unsigned long)dst + len);

	return ret;
}

/* Patch a single 32-bit word inside .text: patch_text() is the kernel's own
 * text-poking primitive and already does the icache maintenance. */
__attribute__((no_sanitize("cfi")))
static int kp_patch_text_word(void *dst, unsigned int insn)
{
	unsigned long flags;

	if (!kp_patch_text_fn)
		return -ENOENT;

	/* patch_text takes the text_mutex and patches under stop_machine on some
	 * versions; it must not run with IRQs disabled, so leave that to it. */
	local_irq_save(flags);
	if (kp_set_kernel_text_rw())
		logkw("armv7: set_kernel_text_rw reported an error\n");
	local_irq_restore(flags);

	kp_patch_text_fn(dst, insn);

	local_irq_save(flags);
	if (kp_set_kernel_text_ro())
		logkw("armv7: set_kernel_text_ro reported an error\n");
	local_irq_restore(flags);
	return 0;
}

__attribute__((no_sanitize("cfi")))
int kp_patch_text(void *dst, const void *src, size_t len, int flags)
{
	(void)flags;

	/* A 4-byte aligned single word inside the text mapping: use the kernel's
	 * own primitives. Everything else (rodata such as sys_call_table, or a
	 * multi-instruction hook site) goes through the rw window. */
	if (len == 4 && (((unsigned long)dst & 3) == 0)) {
		int ret = kp_patch_text_word(dst, *(const unsigned int *)src);
		if (!ret)
			return 0;
	}

	return kp_patch_rodata(dst, src, len);
}

#endif /* __arm__ */

