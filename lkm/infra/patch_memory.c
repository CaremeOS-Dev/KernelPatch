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

/* Cache maintenance is done with inline asm instead of calling the kernel's
 * helpers (dcache_clean_inval_poc / __flush_dcache_area / caches_clean_inval_pou
 * / __flush_icache_range): their names were renamed across 5.10 versions (a
 * statically linked UND reference to the wrong name fails the load outright),
 * and reaching them through runtime-resolved function pointers issues an
 * indirect BLR at the kernel's asm functions, which has no BTI landing pad on
 * every build — the resulting BRK re-enters this module's own CFI-failure hook
 * (installed moments earlier by kp_bypass_kcfi) and recurses until the task
 * stack overflows. The instructions below are architecturally available at
 * EL1 on every arm64 kernel and replicate the helpers' exact behavior. */
static inline unsigned long kp_cache_line_size(bool icache)
{
	unsigned long ctr;
	asm volatile("mrs %0, ctr_el0" : "=r"(ctr));
	unsigned long shift = icache ? ((ctr >> 24) & 0xf) : ((ctr >> 16) & 0xf);
	return 4UL << shift;
}

__attribute__((no_sanitize("cfi")))
static void kp_flush_dcache(unsigned long start, unsigned long len)
{
	unsigned long end = start + len;
	unsigned long line = kp_cache_line_size(false);

	start &= ~(line - 1);
	for (unsigned long addr = start; addr < end; addr += line)
		asm volatile("dc civac, %0" :: "r"(addr));
	asm volatile("dsb sy");
}

__attribute__((no_sanitize("cfi")))
static void kp_flush_icache(unsigned long start, unsigned long end)
{
	unsigned long line = kp_cache_line_size(true);

	for (unsigned long addr = start & ~(line - 1); addr < end; addr += line) {
		asm volatile("dc cvau, %0" :: "r"(addr));
		asm volatile("ic ivau, %0" :: "r"(addr));
	}
	asm volatile("dsb ish");
	asm volatile("isb");
}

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
	 * (kp_patch_data) + inline-asm cache maintenance, so no kernel helper is
	 * needed at all. */
	logki("patch memory ready (fixmap poke; inline dcache/icache maintenance)\n");

	kp_patch_init_mm = (struct mm_struct *)kp_resolve_symbol("init_mm");
	if (!kp_patch_init_mm)
		logkw("failed to resolve init_mm; data (sys_call_table) patch disabled\n");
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
 * set_memory_rw() does not work for the kernel image mapping on this kernel: the device
 * reported set_memory_rw(0xc0101000, 1) -> -EINVAL. set_memory_* on arm32 operates on
 * vmalloc-style areas, while _stext and sys_call_table live in the 1 MB section mapping
 * built by map_lowmem(). The write permission is therefore flipped in the page table
 * directly, which is what kpimg has always done on arm32: its hotpatch_nosync() clears
 * AP[2] on the entry, writes, and restores the entry.
 *
 * The format is the ARMv7 short descriptor one, confirmed from this kernel's config:
 * CONFIG_ARM_LPAE is not set and CONFIG_PGTABLE_LEVELS=2. With TTBCR.N == 0 one L1 table
 * of 4096 entries covers the whole 4 GB at 1 MB per entry, so the slot for a VA is
 * &l1[va >> 20]. A slot is either
 *
 *   0b01  coarse page table -> 4 KB small pages; read-only bit is L_PTE_RDONLY (bit 7)
 *   0b10  1 MB section      -> read-only bit is AP[2] (bit 15)
 *
 * The L1 table is found through TTBR0, which holds its physical address, plus the linear
 * offset PAGE_OFFSET - PHYS_OFFSET. PHYS_OFFSET is a runtime value here because the
 * kernel is built with CONFIG_ARM_PATCH_PHYS_VIRT, so it is read from
 * __pv_phys_pfn_offset rather than assumed.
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

#include "../include/kp_lkm.h"

#define KP_L1_ENTRIES 4096u
#define KP_L1_TYPE_MASK 3u
#define KP_L1_TYPE_TABLE 1u /* entry points at an L2 coarse table */
#define KP_L1_TYPE_SECT 2u  /* 1 MB section (or 16 MB supersection) */
#define KP_L1_SECT_AP2 (1u << 15)
#define KP_L2_PTE_RDONLY (1u << 7)
#define KP_L1_BASE_MASK 0xffffc000u
#define KP_L2_BASE_MASK 0xfffffc00u

static unsigned long kp_linear_offset; /* PAGE_OFFSET - PHYS_OFFSET */

static inline unsigned int kp_read_ttbr0(void)
{
	unsigned int v;
	__asm__ volatile("mrc p15, 0, %0, c2, c0, 0" : "=r"(v));
	return v;
}

static inline void kp_tlb_flush_all(void)
{
	__asm__ volatile("dsb sy" ::: "memory");
	/* TLBIALL: invalidate the whole unified TLB (no ASIDs are managed here). */
	__asm__ volatile("mcr p15, 0, %0, c8, c7, 0" ::"r"(0) : "memory");
	__asm__ volatile("dsb sy" ::: "memory");
	__asm__ volatile("isb" ::: "memory");
}

static inline unsigned int *kp_l1_slot(unsigned long va)
{
	unsigned long l1_va = (kp_read_ttbr0() & KP_L1_BASE_MASK) + kp_linear_offset;
	return &((unsigned int *)l1_va)[(va >> 20) & (KP_L1_ENTRIES - 1)];
}

static inline unsigned int *kp_l2_slot(unsigned int l1_desc, unsigned long va)
{
	unsigned long l2_va = (l1_desc & KP_L2_BASE_MASK) + kp_linear_offset;
	return &((unsigned int *)l2_va)[(va >> 12) & 0xffu];
}

int kp_patch_memory_init(void)
{
	unsigned long pfn_off = kp_resolve_symbol("__pv_phys_pfn_offset");
	unsigned long phys_offset;
	unsigned long stext = kp_resolve_symbol("_stext");
	unsigned long sct = (unsigned long)kp_resolve_symbol("sys_call_table");
	unsigned int *stext_slot;
	unsigned int *sct_slot;

	if (!pfn_off) {
		logke("armv7: __pv_phys_pfn_offset not found; cannot locate the L1 table\n");
		return -ENOENT;
	}
	phys_offset = (unsigned long)(*(unsigned int *)(uintptr_t)pfn_off) << PAGE_SHIFT;
	kp_linear_offset = (unsigned long)CONFIG_PAGE_OFFSET - phys_offset;

	/*
	 * Report the descriptor type for both mapping kinds this backend cares about. If
	 * the kernel used supersections or some other layout, these words say so instead of
	 * the first patch failing obscurely.
	 */
	stext_slot = kp_l1_slot(stext);
	sct_slot = kp_l1_slot(sct);
	logki("patch memory ready (armv7 page-table: lin_off=0x%lx ttbr0=0x%x; "
	      "_stext=0x%lx L1=0x%x type=%u; sys_call_table=0x%lx L1=0x%x type=%u)\n",
	      kp_linear_offset, kp_read_ttbr0(), stext, *stext_slot,
	      *stext_slot & KP_L1_TYPE_MASK, sct, *sct_slot, *sct_slot & KP_L1_TYPE_MASK);

	if (!stext || !sct) {
		logke("armv7: _stext or sys_call_table unresolved\n");
		return -ENOENT;
	}
	return 0;
}

struct kp_write_arg {
	const void *src;
	size_t len;
};

static int kp_write_cb(unsigned long va, void *arg)
{
	struct kp_write_arg *w = (struct kp_write_arg *)arg;

	if (probe_kernel_write((void *)va, w->src, w->len))
		return -EFAULT;
	return 0;
}

__attribute__((no_sanitize("cfi")))
int kp_patch_text(void *dst, const void *src, size_t len, int flags)
{
	unsigned long va = (unsigned long)dst;
	unsigned long page = va & PAGE_MASK;
	unsigned long offset = va & ~PAGE_MASK;
	struct kp_write_arg arg;
	unsigned int *l1, l1_orig, *l2 = 0, l2_orig = 0;
	unsigned int type;
	int ret;

	(void)flags;

	if (offset + len > PAGE_SIZE) {
		logke("armv7: patch at 0x%lx len %zu crosses a page boundary\n", va, len);
		return -EINVAL;
	}

	l1 = kp_l1_slot(page);
	l1_orig = *l1;
	type = l1_orig & KP_L1_TYPE_MASK;

	if (type == KP_L1_TYPE_SECT) {
		*l1 = l1_orig & ~KP_L1_SECT_AP2; /* AP[2]=0 -> PL1 writes allowed */
	} else if (type == KP_L1_TYPE_TABLE) {
		l2 = kp_l2_slot(l1_orig, page);
		l2_orig = *l2;
		if ((l2_orig & KP_L1_TYPE_MASK) != KP_L1_TYPE_SECT) {
			/* L2 entries are small pages: same type field value 0b10. */
			*l2 = l2_orig & ~KP_L2_PTE_RDONLY;
		} else {
			logke("armv7: unexpected L2 entry 0x%x at 0x%lx\n", l2_orig, page);
			return -EFAULT;
		}
	} else {
		logke("armv7: L1 entry 0x%x at 0x%lx is not present\n", l1_orig, page);
		return -EFAULT;
	}
	kp_tlb_flush_all();

	arg.src = src;
	arg.len = len;
	ret = kp_write_cb(va, &arg);

	/* Restore: this kernel runs with CONFIG_STRICT_KERNEL_RWX, so the mapping must go
	 * back to read-only as soon as the write is done. */
	if (l2) {
		*l2 = l2_orig;
	} else {
		*l1 = l1_orig;
	}
	kp_tlb_flush_all();

	if (ret) {
		logke("armv7: probe_kernel_write(0x%lx, %zu) failed: %d\n", va, len, ret);
		return ret;
	}

	/* Text patches must reach the core. flush_icache_all is not in this kernel's
	 * kallsyms, but __flush_icache_all() is an inline in asm/cacheflush.h and covers
	 * the whole I-cache, which is correct for code and harmless for data. */
	__flush_icache_all();
	return 0;
}

#endif /* __arm__ */
