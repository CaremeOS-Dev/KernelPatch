/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_LKM_KPM_RELO_H_
#define _KP_LKM_KPM_RELO_H_

#include <linux/elf.h>
#include <linux/types.h>

struct kp_module;

/*
 * The KPM loader's interfaces are written against Elf64, because a KPM is an ELF64
 * object on arm64. arch/arm's <linux/elf.h> only emits the 32-bit ELF types, so on
 * armv7 Elf64_Shdr does not exist at all.
 *
 * The armv7 relocation engine is not ported (see relo.c: it would need an Elf32_Rel
 * decoder with R_ARM_* types, which is a different piece of work), so the type only
 * has to exist for the prototypes -- nothing dereferences it on that path. Defining
 * a same-size placeholder keeps one header declaration valid on both architectures
 * instead of duplicating every call site behind #ifdef.
 */
#if defined(__aarch64__)
typedef Elf64_Shdr kp_elf_shdr_t;
#else
typedef struct {
	Elf32_Word sh_name;
	Elf32_Word sh_type;
	Elf32_Word sh_flags;
	Elf32_Word sh_addr;
	Elf32_Word sh_offset;
	Elf32_Word sh_size;
	Elf32_Word sh_link;
	Elf32_Word sh_info;
	Elf32_Word sh_addralign;
	Elf32_Word sh_entsize;
	Elf32_Word _pad[6]; /* Elf64_Shdr is 64 bytes; keep the sizes alike */
} kp_elf_shdr_t;
#endif

int kp_apply_relocate(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
		      unsigned int relsec, struct kp_module *me);
int kp_apply_relocate_add(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
			  unsigned int relsec, struct kp_module *me);

#endif /* _KP_LKM_KPM_RELO_H_ */
