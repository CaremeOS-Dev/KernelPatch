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
 * One path for everything, because on this kernel there is no single helper that
 * covers both targets:
 *
 *   - sys_call_table (what the supercall channel needs) lives in rodata, not text;
 *   - inline hook sites live in .text;
 *   - the arm64 trick of writing through a fixmap alias of the physical page exists
 *     on arm32 too (FIX_TEXT_POKE0) but does not do the icache maintenance that
 *     patching instructions requires.
 *
 * So: flip the covering pages writable with the kernel's own set_memory_rw(),
 * write with probe_kernel_write(), flip them back read-only, and invalidate the
 * icache. set_memory_rw/set_memory_ro take a page-aligned address and a page count,
 * and are the primitives arch/arm uses for exactly this (set_kernel_text_rw() is a
 * thin wrapper around them). Resolving them through kallsyms keeps the ko free of
 * any dependency on them being exported.
 *
 * An earlier revision sent every 4-byte aligned write through patch_text(); that was
 * wrong for sys_call_table, which is not in the text mapping. patch_text() is still
 * resolved and used for the single-instruction case, but only after establishing
 * that the address really is inside [_stext, _etext].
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
#include <asm/set_memory.h>

#include "../include/kp_lkm.h"

static int (*kp_set_memory_rw_fn)(unsigned long addr, int numpages);
static int (*kp_set_memory_ro_fn)(unsigned long addr, int numpages);
static int (*kp_patch_text_fn)(void *addr, unsigned int insn);
static unsigned long kp_stext;
static unsigned long kp_etext;

int kp_patch_memory_init(void)
{
	kp_set_memory_rw_fn = (void *)kp_resolve_symbol("set_memory_rw");
	kp_set_memory_ro_fn = (void *)kp_resolve_symbol("set_memory_ro");
	kp_patch_text_fn = (void *)kp_resolve_symbol("patch_text");
	kp_stext = kp_resolve_symbol("_stext");
	kp_etext = kp_resolve_symbol("_etext");

	if (!kp_set_memory_rw_fn) {
		logke("armv7: set_memory_rw unresolved, cannot patch kernel memory\n");
		return -ENOENT;
	}
	logki("patch memory ready (armv7: set_memory_rw=%px ro=%d steps [%lx,%lx) patch_text=%px)\n",
	      kp_set_memory_rw_fn, kp_set_memory_ro_fn != 0, kp_stext, kp_etext,
	      kp_patch_text_fn);
	return 0;
}

static bool kp_addr_in_text(unsigned long addr)
{
	if (!kp_stext || !kp_etext || kp_etext <= kp_stext)
		return false;
	return addr >= kp_stext && addr < kp_etext;
}

__attribute__((no_sanitize("cfi")))
int kp_patch_text(void *dst, const void *src, size_t len, int flags)
{
	unsigned long addr = (unsigned long)dst;
	unsigned long start = addr & PAGE_MASK;
	unsigned long end = (addr + len + PAGE_SIZE - 1) & PAGE_MASK;
	int npages = (int)((end - start) >> PAGE_SHIFT);
	int ret;

	(void)flags;

	/* Single instruction inside .text: let the kernel do it, it takes care of
	 * the icache as well. Only reached once _stext/_etext are known, so a
	 * rodata address can never be sent to a text-poking helper. */
	if (kp_patch_text_fn && len == 4 && (addr & 3) == 0 && kp_addr_in_text(addr))
		return kp_patch_text_fn(dst, *(const unsigned int *)src);

	ret = kp_set_memory_rw_fn(start, npages);
	if (ret) {
		logke("armv7: set_memory_rw(0x%lx, %d) failed: %d\n", start, npages, ret);
		return -EACCES;
	}

	ret = (int)probe_kernel_write(dst, src, len);

	/* Put the pages back: this kernel is built with CONFIG_STRICT_KERNEL_RWX and
	 * CONFIG_STRICT_MODULE_RWX, so leaving text writable would weaken a
	 * mitigation for the rest of the boot. */
	if (kp_set_memory_ro_fn)
		kp_set_memory_ro_fn(start, npages);

	/* ARM32's flush_icache_range() returns void -- it must not be used in a
	 * condition here. */
	flush_icache_range(addr, addr + len);

	if (ret) {
		logke("armv7: probe_kernel_write(0x%lx, %zu) failed: %d\n", addr, len, ret);
		return -EFAULT;
	}
	return 0;
}

#endif /* __arm__ */

