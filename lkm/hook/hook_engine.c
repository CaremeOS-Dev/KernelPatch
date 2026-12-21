// SPDX-License-Identifier: GPL-2.0-or-later
/* Reuse KernelPatch's ARM64 relocation and hook-chain engine. */
#include <linux/compiler.h>
#include <linux/types.h>

#ifndef __noinline
#define __noinline noinline
#endif

/* The original kpimg linker script provides _transit*_end and copies each
 * transit function into hook memory. Linux modules have no such linker
 * markers, so emit a small absolute branch to the resident LKM function. */
#define KP_HOOK_EXTERNAL_CHAIN_PREPARE

#include "../../kernel/base/hook.c"

static hook_err_t hook_chain_prepare(uint32_t *transit, int32_t argno)
{
	uint64_t target;
	hook_chain_t *chain = local_container_of(transit, hook_chain_t, transit);

	if (argno < 0 || argno > 12)
		return -HOOK_BAD_ADDRESS;
	if (argno == 0)
		target = (uint64_t)_transit0;
	else if (argno <= 4)
		target = (uint64_t)_transit4;
	else if (argno <= 8)
		target = (uint64_t)_transit8;
	else
		target = (uint64_t)_transit12;

	/*
	 * The 6-word header puts the hook_chain_t address into a scratch register and
	 * branches to transit[6], where branch_absolute() below jumps to the resident
	 * transit body. Which register that is, and therefore what the header looks like,
	 * is architecture-specific: arm64 uses x16, arm32 uses r12 (see KP_CHAIN_REG and
	 * kp_chain_transit_header() in kernel/include/hook.h).
	 *
	 * This function used to write the arm64 header unconditionally. On arm32 that put
	 * AArch64 encodings (BTI JC / LDR X16 / B / NOP) into the trampoline, so the first
	 * call to the hooked function executed them as ARM instructions, the device took an
	 * undefined-instruction fault and rebooted with no message. Nothing in the C1 build
	 * reaches this code -- only a build that installs an inline hook does.
	 */
#if defined(CONFIG_ARM)
	/* AArch32: ldr r12, [pc, #0] -> transit[2]; b to transit[6] (PC+8+3*4). */
	transit[0] = 0xE59FC000u; /* ldr r12, [pc, #0] */
	transit[1] = 0xEA000003u; /* b   transit[6] */
	transit[2] = (uint32_t)(uintptr_t)chain;
	transit[3] = ARM32_NOP;
	transit[4] = ARM32_NOP;
	transit[5] = ARM32_NOP;
#else
	transit[0] = ARM64_BTI_JC;
	transit[1] = 0x58000070; /* LDR X16, #12 */
	transit[2] = 0x14000004; /* B #16 */
	transit[3] = ARM64_NOP;
	transit[4] = (uint64_t)chain;
	transit[5] = (uint64_t)chain >> 32;
#endif
	return branch_absolute(&transit[6], target) ? HOOK_NO_ERR : -HOOK_TRANSIT_NO_MEM;
}
