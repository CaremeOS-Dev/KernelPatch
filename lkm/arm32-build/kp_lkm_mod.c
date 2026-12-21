// KernelPatch LKM entry object for armv7, standing in for the <module>.mod.c that
// modpost normally generates.
//
// The real lkm/core/init.c calls module_init(kernelpatch_init); without kbuild
// nothing produces __this_module, the vermagic modinfo entry or the __versions
// section, so this file supplies all three and the armv7 link pulls it in.
//
// The __versions entry is the important part: these kernels are
// CONFIG_MODVERSIONS=y with CONFIG_MODULE_FORCE_LOAD=n, and in that combination
// kernel/module.c answers a module with no __versions section with -ENOEXEC from
// try_to_force_load(). The CRC is not invented -- it is the value every one of the
// 52 vendor modules in Z12modules/ carries for module_layout (crc 0x92f53281,
// entry size 64 bytes), because it is a property of this kernel build. With the
// right CRC the version check passes outright instead of relying on the kernel's
// lenient "no symbol version for" warning path.

#include <linux/module.h>
#include <linux/vermagic.h>

/* module_init()/module_exit() in core/init.c create these two global aliases; the
 * real entry functions are static, so the aliases are what a <module>.mod.c refers
 * to. init_module is the one module_init() aliased, and kernelpatch_init_early vs
 * kernelpatch_init is decided inside init.c by NEED_OWN_STACKPROTECTOR -- which is
 * false on armv7 (no CONFIG_ARM64), so init_module is kernelpatch_init there. */
extern int init_module(void);
extern void cleanup_module(void);

#ifndef KBUILD_MODNAME
#define KBUILD_MODNAME "kernelpatch"
#endif

struct module __this_module
    __attribute__((section(".gnu.linkonce.this_module"))) = {
        .name = KBUILD_MODNAME,
        .init = init_module,
        .exit = cleanup_module,
};

MODULE_INFO(vermagic, VERMAGIC_STRING);

/*
 * .plt and .init.plt are mandatory on this kernel.
 *
 * It is built with CONFIG_ARM_MODULE_PLTS=y, and the ARM loader's
 * module_frob_arch_sections() looks for those two sections by name and rejects the image
 * with "module PLT section(s) missing" if either is absent. kbuild gets them from
 * scripts/module.lds.S:
 *
 *     .init.plt 0 : { BYTE(0) }
 *     .plt 0 : { BYTE(0) }
 *
 * A hand-linked module does not run that script, so it has to emit the same one-byte
 * executable placeholders itself. Their size is overwritten by the kernel (it appends the
 * PLT entries it needs); what matters is that the sections exist and are allocatable +
 * executable, which is why the vendor modules show them as AX.
 *
 * This was the actual reason the module was rejected on the device, after the
 * __versions/vermagic work had already been done.
 */
__asm__(
	"	.section .plt,\"ax\",%progbits\n"
	"	.balign 16\n"
	"	.byte 0\n"
	"	.previous\n"
	"	.section .init.plt,\"ax\",%progbits\n"
	"	.byte 0\n"
	"	.previous\n");

/*
 * modpost also emits name=<KBUILD_MODNAME> into .modinfo, and the loader needs it:
 * setup_load_info() looks the module name up there and rejects the image when the
 * entry is absent. .gnu.linkonce.this_module has .name too, but that field is
 * filled *from* modinfo, so it cannot stand in for it. This was missing here while
 * the bootstrap module had it -- caught by dry-running the loader's checks
 * (port/validate-module.py) against a stock vendor module as the control.
 */
MODULE_INFO(name, KBUILD_MODNAME);

/*
 * libgcc's ARM divide-by-zero path calls raise(SIGFPE):
 *
 *     __aeabi_idiv -> __aeabi_idiv0 -> raise
 *
 * We link libgcc so 32-bit divisions resolve to __aeabi_* helpers instead of
 * referring to symbols the kernel does not have, but that pulls `raise` in as an
 * undefined symbol, and the kernel has no such function. Leaving it undefined makes
 * init_module fail with "Unknown symbol raise" -- which reads like a loader rejection
 * and is not one.
 *
 * The kernel has no signal delivery to trigger here anyway: this is only reachable if
 * a division inside the module actually has a zero divisor, which would be a bug in
 * the module rather than something to deliver a signal for. Logging and returning 0
 * keeps the module loadable and makes the division-by-zero visible in the kernel log.
 */
int raise(int sig)
{
	(void)sig;
	printk(KERN_ERR "kernelpatch: divide-by-zero inside the module\n");
	return 0;
}

static const struct modversion_info kp_lkm_versions[]
    __attribute__((section("__versions"), used)) = {
        { .crc = 0x92f53281, .name = "module_layout" },
};

const void *const kp_lkm_versions_ref = &kp_lkm_versions;
