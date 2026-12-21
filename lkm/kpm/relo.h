/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_LKM_KPM_RELO_H_
#define _KP_LKM_KPM_RELO_H_

#include <asm-generic/module.h> /* Elf_Shdr/Elf_Sym: Elf32_* on arm32, Elf64_* on arm64 */
#include <linux/elf.h>
#include <linux/types.h>

struct kp_module;

/*
 * Width aliases for the KPM loader.
 *
 * <asm-generic/module.h> picks the ELF width from CONFIG_64BIT: arm64 gets
 * Elf64_*, arm32 (CONFIG_64BIT off) gets Elf32_*. The loader's layout/symbol
 * code is written against these aliases, so it works on both widths unchanged.
 * Only the relocation applier differs: arm64 KPMs are ELF64 + SHT_RELA with
 * R_AARCH64_*, arm32 KPMs are ELF32 + SHT_REL with R_ARM_*. Each architecture
 * implements its own behind kp_apply_relocate() / kp_apply_relocate_add().
 */
typedef Elf_Shdr kp_elf_shdr_t;
typedef Elf_Sym kp_elf_sym_t;

#if !defined(__aarch64__)
typedef Elf32_Rel kp_elf_rel_t;
#endif

int kp_apply_relocate(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
		      unsigned int relsec, struct kp_module *me);
int kp_apply_relocate_add(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
			  unsigned int relsec, struct kp_module *me);

#endif /* _KP_LKM_KPM_RELO_H_ */
