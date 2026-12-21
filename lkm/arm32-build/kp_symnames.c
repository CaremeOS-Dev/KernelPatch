/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The list of symbol names this module resolves at runtime through
 * kp_resolve_symbol() / kallsyms_lookup_name(), emitted into the module itself.
 *
 * Why it lives here rather than in apd: the names are facts about *this* code. When a
 * kp_resolve_symbol("X") call is added or removed, this table has to change with it, and
 * putting the table in the other repository guarantees it eventually drifts. apd's
 * `ksym-check` reads this section out of the .ko, so there is exactly one place to edit
 * and a stale list is impossible.
 *
 * Format: NUL-separated entries, each "<kind>:<name>", where kind is
 *
 *   R  required -- init fails without it (the module may still load)
 *   O  optional -- the code degrades or falls back
 *   A  arm64-only -- expected absent on armv7; listed so its absence is not alarming
 *
 * Keep this in sync with the kp_resolve_symbol()/kallsyms_lookup_name() calls in
 * lkm/**. A name that is not looked up anywhere is harmless here (it just gets reported),
 * but a lookup that is missing from this table is invisible to the pre-flight check.
 */
#ifndef KP_LKM_SYMNAMES_SECTION
#define KP_LKM_SYMNAMES_SECTION ".kp_symnames"
#endif

__attribute__((section(KP_LKM_SYMNAMES_SECTION), used, aligned(1)))
const char kp_resolved_symbol_names[] =
	/* syscall hijack: no table, no supercall channel */
	"R:sys_call_table\0"
	/*
	 * armv7 page-table walking: the L1 table is reached through TTBR0 plus the linear
	 * offset, and the offset needs the runtime PHYS_OFFSET (CONFIG_ARM_PATCH_PHYS_VIRT).
	 * Without this variable the patch backend cannot locate the page table at all.
	 */
	"R:__pv_phys_pfn_offset\0"
	/* memory patching: kept for the arm64 path and as a diagnostic */
	"O:set_memory_rw\0"
	/* hook runtime allocator: kp_hook_runtime_init() fails without it */
	"R:module_alloc\0"
	"O:set_memory_ro\0"
	"O:set_memory_x\0"
	"O:set_memory_nx\0"
	"O:patch_text\0"
	"O:module_memfree\0"
	/*
	 * Code patching must park the other CPUs (stop_machine) -- without it a patch of a
	 * hot function races every core that is executing it. Optional only in the sense
	 * that the module still loads without it and says so; inline hooks are unsafe then.
	 */
	"O:stop_machine\0"
	"O:flush_icache_all\0"
	"O:_stext\0"
	"O:_etext\0"
	"O:init_mm\0"
	"O:kallsyms_on_each_symbol\0"
	/* su path */
	"O:getname_flags\0"
	"O:__original_getname_flags\0"
	"O:getname_kernel\0"
	"O:putname\0"
	"O:dentry_path_raw\0"
	"O:security_path_rename\0"
	"O:security_inode_rename\0"
	/* arm64-only: expected absent on armv7, the code is guarded */
	"A:__arm64_sys_openat\0"
	"A:__cfi_slowpath\0"
	"A:__cfi_slowpath_diag\0"
	"A:report_cfi_failure\0"
	"A:find_check_fn\0"
	"A:execmem_alloc\0"
	"A:execmem_free\0"
	"A:selinux_blob_sizes\0"
	;
