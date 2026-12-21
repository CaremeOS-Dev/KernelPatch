// KernelPatch ARM32 module bootstrap, built against the kernel's own kheaders
// (carved out of boot.img: CONFIG_IKHEADERS=y).
//
// Goal of this file: prove the three things a loadable module needs on this kernel
// before any hook engine work is worth doing.
//
//   1. vermagic matches exactly what 5.4.210-perf expects;
//   2. .gnu.linkonce.this_module is exactly sizeof(struct module) for a kernel
//      built with CONFIG_ARM_UNWIND + CONFIG_ARM_MODULE_PLTS + CONFIG_MODVERSIONS;
//   3. undefined symbols are left undefined on purpose -- apd's insmod rewrites
//      every SHN_UNDEF symbol to SHN_ABS with the address from /proc/kallsyms
//      before calling init_module(2). That is what makes CONFIG_MODVERSIONS=y
//      survivable: after the rewrite the kernel has no symbol to check a CRC for.
//
// Build: see build-arm32.sh in this directory.

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/vermagic.h>

#ifndef KBUILD_MODNAME
#define KBUILD_MODNAME "kernelpatch"
#endif

/*
 * Only printk, and that is a deliberate choice.
 *
 * This module's single job is to answer one question: does the module *loader*
 * accept our hand-built ELF? Everything that can make it say no -- vermagic,
 * sizeof(struct module), the __versions section, ELF validity, relocation types --
 * is settled before a single line of this code runs. So the module must reference
 * only symbols that are certainly exported, otherwise a failure says "unknown
 * symbol" and tells us nothing about the loader.
 *
 * kallsyms_lookup_name was the obvious thing to reach for here and it was wrong:
 * this kernel does not export it (Android 5.4 removed that export -- the string is
 * absent from __ksymtab_strings in the image, while commit_creds, prepare_creds,
 * prepare_kernel_cred, abort_creds, init_task, security_secctx_to_secid and printk
 * are all present). Loading this module with busybox insmod would then have failed
 * with "Unknown symbol", which looks like a loader rejection but is not one. Symbol
 * lookup belongs to the full LKM, where apd relocates undefined symbols from
 * /proc/kallsyms before the load.
 */
extern int printk(const char *fmt, ...);

static int kp_arm32_probe(void)
{
    printk("kernelpatch-arm32: module loaded on %s\n", UTS_RELEASE);
    printk("kernelpatch-arm32: vermagic=%s\n", VERMAGIC_STRING);
    printk("kernelpatch-arm32: loader accepted the module, nothing installed\n");
    return 0;
}

static int __init kp_init(void)
{
    return kp_arm32_probe();
}

static void __exit kp_exit(void)
{
    printk("kernelpatch-arm32: unloaded\n");
}

module_init(kp_init);
module_exit(kp_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("KernelPatch arm32 jailbreak bootstrap");
MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);

/*
 * Mandatory on kernels built with CONFIG_ARM_MODULE_PLTS=y: the ARM loader's
 * module_frob_arch_sections() looks for .plt and .init.plt by name and refuses the image
 * with "module PLT section(s) missing" if either is absent. kbuild emits them via
 * scripts/module.lds.S (".plt 0 : { BYTE(0) }"); a hand-linked module has to emit the
 * same one-byte executable placeholders itself.
 */
__asm__(
	"	.section .plt,\"ax\",%progbits\n"
	"	.balign 16\n"
	"	.byte 0\n"
	"	.previous\n"
	"	.section .init.plt,\"ax\",%progbits\n"
	"	.byte 0\n"
	"	.previous\n");

// modpost normally emits this into <module>.mod.c. Without kbuild we emit it
// ourselves; the kernel rejects the module unless this section exists and its size
// is exactly sizeof(struct module), so the size is asserted at build time by
// build-arm32.sh.
struct module __this_module
    __attribute__((section(".gnu.linkonce.this_module"))) = {
        .name = KBUILD_MODNAME,
        .init = kp_init,
        .exit = kp_exit,
};

/*
 * Why this section exists at all -- it is what makes the module loadable on these
 * kernels, and the CRC below is not invented.
 *
 * The XTC kernels are built with CONFIG_MODVERSIONS=y and, crucially,
 * CONFIG_MODULE_FORCE_LOAD=n. In that combination kernel/module.c does:
 *
 *     if (info->index.vers == 0)                   // module has no __versions
 *             return try_to_force_load(...) == 0;   // -> -ENOEXEC, always
 *
 * and try_to_force_load() is compiled to just `return -ENOEXEC;` when
 * FORCE_LOAD is off -- which is why a structurally valid .ko was rejected with
 * "Exec format error". Confirmed against the running image: the
 * "force loading module" string is absent (that warn is compiled out) while
 * "no symbol version for" is present.
 *
 * module_layout's CRC is a property of the kernel build, so it can be read off any
 * module the vendor shipped for this exact kernel. All 52 modules in Z12modules/
 * carry the same first __versions entry -- crc 0x92f53281, name "module_layout" --
 * and the entry size is 64 bytes (4-byte crc + 60-byte name), which matches
 * sizeof(struct modversion_info) here. Using that value makes this module's version
 * check pass cleanly instead of relying on the lenient "no symbol version for"
 * warning path.
 */
static const struct modversion_info kp_versions[]
    __attribute__((section("__versions"), used)) = {
        { .crc = 0x92f53281, .name = "module_layout" },
};

/* Keep a reference so nothing optimises the array away in a -Os build. */
const void *const kp_versions_ref = &kp_versions;
