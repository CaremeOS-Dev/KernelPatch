// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * Ported from kernel/patch/module/relo.c. Applies relocations to a loaded KPM
 * image: AArch64 RELA (R_AARCH64_*, encoder from insn.c) on arm64, and ARM32
 * SHT_REL (R_ARM_*) on armv7 -- the arm32 applier was ported from the kpimg
 * arm32 path (kernel/patch/module/relo.c), which already had it.
 */
#include "relo.h"

#include <linux/errno.h>
#include <linux/types.h>

#if defined(__aarch64__)
#include "insn.h"
#include "module.h"

#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include <linux/types.h>

enum kp_aarch64_reloc_op {
	RELOC_OP_NONE,
	RELOC_OP_ABS,
	RELOC_OP_PREL,
	RELOC_OP_PAGE,
};

static u64 do_reloc(enum kp_aarch64_reloc_op reloc_op, void *place, u64 val)
{
	switch (reloc_op) {
	case RELOC_OP_ABS:
		return val;
	case RELOC_OP_PREL:
		return val - (u64)place;
	case RELOC_OP_PAGE:
		return (val & ~0xfff) - ((u64)place & ~0xfff);
	case RELOC_OP_NONE:
		return 0;
	}

	pr_err("do_reloc: unknown relocation operation %d\n", reloc_op);
	return 0;
}

static int reloc_data(enum kp_aarch64_reloc_op op, void *place, u64 val, int len)
{
	u64 imm_mask = (1 << len) - 1;
	s64 sval = do_reloc(op, place, val);

	switch (len) {
	case 16:
		*(s16 *)place = sval;
		break;
	case 32:
		*(s32 *)place = sval;
		break;
	case 64:
		*(s64 *)place = sval;
		break;
	default:
		pr_err("Invalid length (%d) for data relocation\n", len);
		return 0;
	}

	/* Extract the upper value bits (including the sign bit) and
	 * shift them to bit 0. */
	sval = (s64)(sval & ~(imm_mask >> 1)) >> (len - 1);

	/* Overflow if the value is not representable in len bits. */
	if ((u64)(sval + 1) > 2)
		return -ERANGE;

	return 0;
}

static int reloc_insn_movw(enum kp_aarch64_reloc_op op, void *place, u64 val, int lsb,
			   enum kp_aarch64_insn_imm_type imm_type)
{
	u64 imm, limit = 0;
	s64 sval;
	u32 insn = *(u32 *)place;

	sval = do_reloc(op, place, val);
	sval >>= lsb;
	imm = sval & 0xffff;

	if (imm_type == KP_AARCH64_INSN_IMM_MOVNZ) {
		/* For signed MOVW relocations, manipulate the instruction
		 * encoding depending on whether the immediate is negative. */
		insn &= ~(3 << 29);
		if ((s64)imm >= 0) {
			/* >=0: MOVZ (opcode 10b). */
			insn |= 2 << 29;
		} else {
			/* <0: MOVN (opcode 00b), invert the immediate. */
			imm = ~imm;
		}
		imm_type = KP_AARCH64_INSN_IMM_MOVK;
	}

	insn = kp_aarch64_insn_encode_immediate(imm_type, insn, imm);
	*(u32 *)place = insn;

	sval >>= 16;

	/* For unsigned immediates, the sign bit is past the most significant
	 * bit of the field; AARCH64_INSN_IMM_16 is unsigned. */
	if (imm_type != KP_INSN_IMM_16) {
		sval++;
		limit++;
	}

	if ((u64)sval > limit)
		return -ERANGE;

	return 0;
}

static int reloc_insn_imm(enum kp_aarch64_reloc_op op, void *place, u64 val, int lsb, int len,
			  enum kp_aarch64_insn_imm_type imm_type)
{
	u64 imm, imm_mask;
	s64 sval;
	u32 insn = *(u32 *)place;

	sval = do_reloc(op, place, val);
	sval >>= lsb;
	imm_mask = (BIT(lsb + len) - 1) >> lsb;
	imm = sval & imm_mask;
	insn = kp_aarch64_insn_encode_immediate(imm_type, insn, imm);
	*(u32 *)place = insn;

	sval = (s64)(sval & ~(imm_mask >> 1)) >> (len - 1);
	if ((u64)(sval + 1) >= 2)
		return -ERANGE;

	return 0;
}

int kp_apply_relocate(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
		      unsigned int relsec, struct kp_module *me)
{
	return 0;
}

int kp_apply_relocate_add(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
			  unsigned int relsec, struct kp_module *me)
{
	unsigned int i;
	int ovf;
	bool overflow_check;
	Elf64_Sym *sym;
	void *loc;
	u64 val;
	Elf64_Rela *rel = (void *)sechdrs[relsec].sh_addr;

	for (i = 0; i < sechdrs[relsec].sh_size / sizeof(*rel); i++) {
		/* loc corresponds to P in the AArch64 ELF document. */
		loc = (void *)sechdrs[sechdrs[relsec].sh_info].sh_addr + rel[i].r_offset;
		/* sym is the ELF symbol we're referring to. */
		sym = (Elf64_Sym *)sechdrs[symindex].sh_addr + ELF64_R_SYM(rel[i].r_info);
		/* val corresponds to (S + A) in the AArch64 ELF document. */
		val = sym->st_value + rel[i].r_addend;

		overflow_check = true;

		switch (ELF64_R_TYPE(rel[i].r_info)) {
		/* Null relocations. */
		case R_ARM_NONE:
		case R_AARCH64_NONE:
			ovf = 0;
			break;
		/* Data relocations. */
		case R_AARCH64_ABS64:
			overflow_check = false;
			ovf = reloc_data(RELOC_OP_ABS, loc, val, 64);
			break;
		case R_AARCH64_ABS32:
			ovf = reloc_data(RELOC_OP_ABS, loc, val, 32);
			break;
		case R_AARCH64_ABS16:
			ovf = reloc_data(RELOC_OP_ABS, loc, val, 16);
			break;
		case R_AARCH64_PREL64:
			overflow_check = false;
			ovf = reloc_data(RELOC_OP_PREL, loc, val, 64);
			break;
		case R_AARCH64_PREL32:
			ovf = reloc_data(RELOC_OP_PREL, loc, val, 32);
			break;
		case R_AARCH64_PREL16:
			ovf = reloc_data(RELOC_OP_PREL, loc, val, 16);
			break;

		/* MOVW instruction relocations. */
		case R_AARCH64_MOVW_UABS_G0_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G0:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 0, KP_INSN_IMM_16);
			break;
		case R_AARCH64_MOVW_UABS_G1_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G1:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 16, KP_INSN_IMM_16);
			break;
		case R_AARCH64_MOVW_UABS_G2_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G2:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 32, KP_INSN_IMM_16);
			break;
		case R_AARCH64_MOVW_UABS_G3:
			overflow_check = false;
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 48, KP_INSN_IMM_16);
			break;
		case R_AARCH64_MOVW_SABS_G0:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 0, KP_AARCH64_INSN_IMM_MOVNZ);
			break;
		case R_AARCH64_MOVW_SABS_G1:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 16, KP_AARCH64_INSN_IMM_MOVNZ);
			break;
		case R_AARCH64_MOVW_SABS_G2:
			ovf = reloc_insn_movw(RELOC_OP_ABS, loc, val, 32, KP_AARCH64_INSN_IMM_MOVNZ);
			break;
		case R_AARCH64_MOVW_PREL_G0_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_PREL_G0:
			ovf = reloc_insn_movw(RELOC_OP_PREL, loc, val, 0, KP_AARCH64_INSN_IMM_MOVK);
			break;
		case R_AARCH64_MOVW_PREL_G1_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_PREL_G1:
			ovf = reloc_insn_movw(RELOC_OP_PREL, loc, val, 16, KP_AARCH64_INSN_IMM_MOVK);
			break;
		case R_AARCH64_MOVW_PREL_G2_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_MOVW_PREL_G2:
			ovf = reloc_insn_movw(RELOC_OP_PREL, loc, val, 32, KP_AARCH64_INSN_IMM_MOVK);
			break;
		case R_AARCH64_MOVW_PREL_G3:
			overflow_check = false;
			ovf = reloc_insn_movw(RELOC_OP_PREL, loc, val, 48, KP_AARCH64_INSN_IMM_MOVNZ);
			break;
		/* Immediate instruction relocations. */
		case R_AARCH64_LD_PREL_LO19:
			ovf = reloc_insn_imm(RELOC_OP_PREL, loc, val, 2, 19, KP_INSN_IMM_19);
			break;
		case R_AARCH64_ADR_PREL_LO21:
			ovf = reloc_insn_imm(RELOC_OP_PREL, loc, val, 0, 21, KP_INSN_IMM_ADR);
			break;
		case R_AARCH64_ADR_PREL_PG_HI21_NC:
			overflow_check = false;
			fallthrough;
		case R_AARCH64_ADR_PREL_PG_HI21:
			ovf = reloc_insn_imm(RELOC_OP_PAGE, loc, val, 12, 21, KP_INSN_IMM_ADR);
			break;
		case R_AARCH64_ADD_ABS_LO12_NC:
		case R_AARCH64_LDST8_ABS_LO12_NC:
			overflow_check = false;
			ovf = reloc_insn_imm(RELOC_OP_ABS, loc, val, 0, 12, KP_INSN_IMM_12);
			break;
		case R_AARCH64_LDST16_ABS_LO12_NC:
			overflow_check = false;
			ovf = reloc_insn_imm(RELOC_OP_ABS, loc, val, 1, 11, KP_INSN_IMM_12);
			break;
		case R_AARCH64_LDST32_ABS_LO12_NC:
			overflow_check = false;
			ovf = reloc_insn_imm(RELOC_OP_ABS, loc, val, 2, 10, KP_INSN_IMM_12);
			break;
		case R_AARCH64_LDST64_ABS_LO12_NC:
			overflow_check = false;
			ovf = reloc_insn_imm(RELOC_OP_ABS, loc, val, 3, 9, KP_INSN_IMM_12);
			break;
		case R_AARCH64_LDST128_ABS_LO12_NC:
			overflow_check = false;
			ovf = reloc_insn_imm(RELOC_OP_ABS, loc, val, 4, 8, KP_INSN_IMM_12);
			break;
		case R_AARCH64_TSTBR14:
			ovf = reloc_insn_imm(RELOC_OP_PREL, loc, val, 2, 14, KP_INSN_IMM_14);
			break;
		case R_AARCH64_CONDBR19:
			ovf = reloc_insn_imm(RELOC_OP_PREL, loc, val, 2, 19, KP_INSN_IMM_19);
			break;
		case R_AARCH64_JUMP26:
		case R_AARCH64_CALL26:
			ovf = reloc_insn_imm(RELOC_OP_PREL, loc, val, 2, 26, KP_INSN_IMM_26);
			break;
		default:
			pr_err("unsupported RELA relocation: %llu\n", ELF64_R_TYPE(rel[i].r_info));
			return -ENOEXEC;
		}

		if (overflow_check && ovf == -ERANGE)
			goto overflow;
	}
	return 0;
overflow:
	pr_err("overflow in relocation type %d val %llx\n", (int)ELF64_R_TYPE(rel[i].r_info), val);
	return -ENOEXEC;
}

#else /* !__aarch64__ : arm32 (ELF32 + SHT_REL + R_ARM_*) */

#include "module.h"

#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include <linux/types.h>

/*
 * ARM32 KPM relocations.
 *
 * Ported from kernel/patch/module/relo.c (the kpimg arm32 path already does
 * this; the LKM's KPM loader had never been given the arm32 applier).
 *
 * A 32-bit KPM is an ELF32 ET_REL object with SHT_REL relocation sections:
 * there is no per-entry addend, the addend is the value already in the word
 * being patched. Measured relocation set for kpms/demo-hello built with
 * arm-linux-gnueabi-gcc -O2 -marm -march=armv7-a -mlong-calls:
 *
 *   R_ARM_MOVW_ABS_NC / R_ARM_MOVT_ABS   movw/movt pair for a full 32-bit address
 *   R_ARM_ABS32                          .word <absolute address>
 *   R_ARM_CALL / R_ARM_JUMP24            bl/b; intra-module only (see below)
 *   R_ARM_NONE
 *
 * External kernel calls MUST be built with -mlong-calls (kpms/kpm-arm32.mk):
 * without it GCC emits `bl <kernel symbol>` (R_ARM_CALL), whose signed 24-bit
 * word offset only reaches +/-32 MB, while a KPM lives in module_alloc memory
 * and kernel text is hundreds of MB away. With -mlong-calls the compiler
 * materialises the callee with movw/movt + blx rX, which the MOVW/MOVT
 * relocations cover. Calls between functions inside the same KPM (e.g.
 * demo-inlinehook's `bl add`) stay R_ARM_CALL and are range-checked below.
 *
 * ARM32 is little-endian and KPMs are built with -mno-unaligned-access, so
 * every access below is an explicit 32-bit load/store.
 */

#define ARM_MOV_IMM4(X) (((X) >> 12) & 0xf) /* imm4  -> bits 19:16 */
#define ARM_MOV_IMM12(X) ((X) & 0xfff)      /* imm12 -> bits 11:0  */

static u32 kp_arm_ldr32(const void *p)
{
	u32 v;
	__builtin_memcpy(&v, p, sizeof(v));
	return v;
}

static void kp_arm_str32(void *p, u32 v)
{
	__builtin_memcpy(p, &v, sizeof(v));
}

/*
 * Write a full 32-bit absolute address into the MOVW/MOVT pair at @place.
 * The compiler emits MOVW (low half) and MOVT (high half) adjacent; the
 * relocation record can point at either instruction, so handle both orders.
 */
static int kp_arm_reloc_movw_movt(void *place, u32 val)
{
	u32 *insn = (u32 *)place;
	u32 insn0 = kp_arm_ldr32(insn);

	if ((insn0 & 0x0ff00000u) != 0x03000000u && (insn0 & 0x0ff00000u) != 0x03400000u) {
		pr_err("kpm arm: not a MOVW/MOVT at %px: %08x\n", place, insn0);
		return -ENOEXEC;
	}

	if ((insn0 & 0x0ff00000u) == 0x03000000u) {
		/* At MOVW: patch it and its MOVT neighbour. */
		u32 insn1 = kp_arm_ldr32(insn + 1);
		if ((insn1 & 0x0ff00000u) != 0x03400000u) {
			pr_err("kpm arm: no MOVT after MOVW at %px\n", place);
			return -ENOEXEC;
		}
		kp_arm_str32(insn, (insn0 & 0xfff0f000u) | (ARM_MOV_IMM4(val) << 16) | ARM_MOV_IMM12(val));
		kp_arm_str32(insn + 1,
			     (insn1 & 0xfff0f000u) | (ARM_MOV_IMM4(val >> 16) << 16) |
				     ARM_MOV_IMM12(val >> 16));
	} else {
		/* At MOVT: patch the MOVW before it and this one. */
		u32 prev = kp_arm_ldr32(insn - 1);
		if ((prev & 0x0ff00000u) != 0x03000000u) {
			pr_err("kpm arm: no MOVW before MOVT at %px\n", place);
			return -ENOEXEC;
		}
		kp_arm_str32(insn - 1, (prev & 0xfff0f000u) | (ARM_MOV_IMM4(val) << 16) | ARM_MOV_IMM12(val));
		kp_arm_str32(insn, (insn0 & 0xfff0f000u) | (ARM_MOV_IMM4(val >> 16) << 16) |
					   ARM_MOV_IMM12(val >> 16));
	}
	return 0;
}

/*
 * SHT_REL applier for arm32 KPMs.
 *
 * S is the (already simplified) symbol value: simplify_symbols() has turned
 * section-relative st_value into absolute addresses and resolved SHN_UNDEF
 * names to kernel / compat-symbol addresses. A is the addend held in the
 * patched location. P is the relocation site itself.
 */
int kp_apply_relocate(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
		      unsigned int relsec, struct kp_module *me)
{
	unsigned int i;
	Elf_Sym *sym;
	void *loc;
	u32 val;
	kp_elf_rel_t *rel = (void *)sechdrs[relsec].sh_addr;

	(void)strtab;
	(void)me;

	for (i = 0; i < sechdrs[relsec].sh_size / sizeof(*rel); i++) {
		loc = (void *)sechdrs[sechdrs[relsec].sh_info].sh_addr + rel[i].r_offset;
		sym = (Elf_Sym *)sechdrs[symindex].sh_addr + ELF_R_SYM(rel[i].r_info);
		val = (u32)sym->st_value;

		switch (ELF_R_TYPE(rel[i].r_info)) {
		case R_ARM_NONE:
			break;

		case R_ARM_ABS32:
			/* (S + A) where A is the word already at the site. */
			kp_arm_str32(loc, kp_arm_ldr32(loc) + val);
			break;

		case R_ARM_MOVW_ABS_NC:
		case R_ARM_MOVT_ABS: {
			int rc = kp_arm_reloc_movw_movt(loc, val);
			if (rc)
				return rc;
			break;
		}

		case R_ARM_CALL:
		case R_ARM_JUMP24:
		case R_ARM_PC24: {
			/*
			 * ARM `bl` / `b` with a signed 24-bit word offset:
			 *
			 *      field  = S + A - P   (ARM ELF ABI)
			 *      target = P + 8 + field  (CPU branch semantics)
			 *
			 * With A = -8 (what GCC emits for an unresolved `bl`,
			 * imm24 = 0xfffffe) the branch lands exactly on S.
			 * Caller and callee must live inside the same KPM image,
			 * and the +/-32 MB range check enforces that.
			 */
			u32 insn = kp_arm_ldr32(loc);
			s32 a = (s32)(insn << 8) >> 6; /* sign-extend imm24, then << 2 */
			s32 field = (s32)(val + (u32)a - (u32)(unsigned long)loc);
			s32 imm24;

			if (field & 3) {
				pr_err("kpm arm: unaligned branch relocation (field=%d) at %px\n",
				       field, loc);
				return -ENOEXEC;
			}
			imm24 = field >> 2;
			if (imm24 < -0x800000 || imm24 > 0x7fffff) {
				pr_err("kpm arm: branch to %08x out of +/-32MB range from %px "
				       "(external symbol? build with -mlong-calls)\n",
				       (unsigned)val, loc);
				return -ENOEXEC;
			}
			kp_arm_str32(loc, (insn & 0xff000000u) | ((u32)imm24 & 0x00ffffffu));
			break;
		}

		default:
			pr_err("kpm arm: unsupported ARM relocation type %u at %px\n",
			       (unsigned)ELF_R_TYPE(rel[i].r_info), loc);
			return -ENOEXEC;
		}
	}
	return 0;
}

int kp_apply_relocate_add(kp_elf_shdr_t *sechdrs, const char *strtab, unsigned int symindex,
			  unsigned int relsec, struct kp_module *me)
{
	(void)sechdrs;
	(void)strtab;
	(void)symindex;
	(void)relsec;
	(void)me;
	/* arm32 KPMs are SHT_REL; apply_relocations() dispatches REL to
	 * kp_apply_relocate(). A SHT_RELA section on arm32 is a build bug. */
	return -ENOSYS;
}

#endif /* __aarch64__ */
