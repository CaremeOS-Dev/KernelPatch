#!/usr/bin/env python3
"""
Dry-run the ARM kernel module loader's rejection checks.

The point is to find out, offline, whether init_module() would refuse an .ko before
anybody pushes it to a device whose dmesg is stubbed out. Only the checks that can
produce -ENOEXEC are modelled, in the order kernel/module.c performs them:

  elf_validity_check()   magic, e_type == ET_REL, elf_check_arch (ARM: EM_ARM and
                         EABI 4/5 in e_flags), e_shentsize, section-header string
                         table, every section inside the file
  setup_load_info()      .gnu.linkonce.this_module must exist, size == struct module
  check_modinfo()        vermagic present and equal to the running kernel's;
                         name present
  modversions            __versions must exist (FORCE_LOAD is off on these kernels,
                         so a module without it is rejected)

A stock vendor module is used as the positive control: if the validator rejects it,
the validator is wrong, not the module.
"""

import struct
import sys

EM_ARM = 40
ET_REL = 1
SHT_NOBITS = 8
SHT_REL = 9
SHT_RELA = 4

# arch/arm/kernel/module.c: the relocation types its apply_relocate() implements.
# The MOVW/MOVT *PREL* pair (42/43 and the Thumb variants) matter: they appear in
# every vendor module here, so a list without them rejects stock modules and the
# validator, not the module, is wrong.
ARM_SUPPORTED_RELOCS = {
    "R_ARM_NONE", "R_ARM_PC24", "R_ARM_ABS32", "R_ARM_REL32", "R_ARM_PREL31",
    "R_ARM_THM_CALL", "R_ARM_CALL", "R_ARM_JUMP24", "R_ARM_PLT32",
    "R_ARM_MOVW_ABS_NC", "R_ARM_MOVT_ABS",
    "R_ARM_MOVW_PREL_NC", "R_ARM_MOVT_PREL",
    "R_ARM_THM_MOVW_ABS_NC", "R_ARM_THM_MOVT_ABS",
    "R_ARM_THM_MOVW_PREL_NC", "R_ARM_THM_MOVT_PREL",
    "R_ARM_THM_JUMP24",
}

ARM_RELOC_NAMES = {
    0: "R_ARM_NONE", 2: "R_ARM_PC24", 3: "R_ARM_ABS32", 4: "R_ARM_REL32",
    10: "R_ARM_THM_CALL", 22: "R_ARM_THM_JUMP24", 28: "R_ARM_CALL",
    29: "R_ARM_JUMP24", 30: "R_ARM_PLT32", 40: "R_ARM_MOVW_ABS_NC",
    41: "R_ARM_MOVT_ABS", 42: "R_ARM_MOVW_PREL_NC", 43: "R_ARM_MOVT_PREL",
    44: "R_ARM_THM_MOVW_ABS_NC", 45: "R_ARM_THM_MOVT_ABS",
    46: "R_ARM_THM_MOVW_PREL_NC", 47: "R_ARM_THM_MOVT_PREL",
    102: "R_ARM_THM_PC11", 103: "R_ARM_PREL31",
}

EXPECT_VERMAGIC = "5.4.210-perf SMP preempt mod_unload modversions ARMv7 p2v8 "
SIZEOF_STRUCT_MODULE = 576


class Checker:
    def __init__(self, path, expect_this_module=SIZEOF_STRUCT_MODULE):
        self.path = path
        self.buf = open(path, "rb").read()
        self.fails = []
        self.notes = []
        self.expect_this_module = expect_this_module

    def fail(self, msg):
        self.fails.append(msg)

    def note(self, msg):
        self.notes.append(msg)

    def run(self):
        b = self.buf
        if b[:4] != b"\x7fELF":
            self.fail("no ELF magic")
            return

        ei_class, ei_data = b[4], b[5]
        e_type, e_machine = struct.unpack_from("<HH", b, 16)
        e_flags = struct.unpack_from("<I", b, 36)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 46)

        if ei_class != 1:
            self.fail("EI_CLASS %d: not ELFCLASS32" % ei_class)
        if ei_data != 1:
            self.fail("EI_DATA %d: not little endian" % ei_data)
        if e_type != ET_REL:
            self.fail("e_type %d: not ET_REL" % e_type)
        if e_machine != EM_ARM:
            self.fail("e_machine %d: not EM_ARM" % e_machine)
        eabi = (e_flags >> 24) & 0xFF
        if eabi not in (4, 5):
            self.fail("e_flags EABI version %d: kernel accepts only 4 or 5" % eabi)
        if e_shentsize != 40:
            self.fail("e_shentsize %d: expected sizeof(Elf32_Shdr) == 40" % e_shentsize)
        if e_shnum == 0:
            self.fail("e_shnum 0")
            return
        if e_shstrndx >= e_shnum:
            self.fail("e_shstrndx %d out of range" % e_shstrndx)

        shoff = struct.unpack_from("<I", b, 32)[0]
        shdrs = []
        for i in range(e_shnum):
            off = shoff + i * 40
            (name, stype, flags, addr, offset, size, link, info, align, entsize) = \
                struct.unpack_from("<IIIIIIIIII", b, off)
            shdrs.append(dict(name=name, type=stype, flags=flags, addr=addr,
                              offset=offset, size=size, link=link, info=info,
                              align=align, entsize=entsize))

        # section header string table
        strtab = b""
        if e_shstrndx < len(shdrs):
            s = shdrs[e_shstrndx]
            if s["type"] != SHT_NOBITS:
                strtab = b[s["offset"]:s["offset"] + s["size"]]

        def secname(i):
            n = shdrs[i]["name"]
            end = strtab.find(b"\x00", n)
            return strtab[n:end].decode("latin1") if end >= 0 else ""

        # every non-NOBITS section must lie inside the file
        for i, s in enumerate(shdrs):
            if s["type"] == SHT_NOBITS:
                continue
            if s["offset"] + s["size"] > len(b):
                self.fail("section %d (%s) extends past EOF" % (i, secname(i)))

        names = {secname(i): i for i in range(len(shdrs))}

        # .gnu.linkonce.this_module
        tm = names.get(".gnu.linkonce.this_module")
        if tm is None:
            self.fail("missing .gnu.linkonce.this_module")
        else:
            size = shdrs[tm]["size"]
            if size != self.expect_this_module:
                self.fail(".gnu.linkonce.this_module size %d != sizeof(struct module) %d"
                          % (size, self.expect_this_module))

        # .modinfo: name + vermagic
        mi = names.get(".modinfo")
        vermagic = None
        modname = None
        if mi is None:
            self.fail("missing .modinfo")
        else:
            s = shdrs[mi]
            blob = b[s["offset"]:s["offset"] + s["size"]]
            for item in blob.split(b"\x00"):
                if item.startswith(b"vermagic="):
                    vermagic = item[len(b"vermagic="):].decode("latin1")
                elif item.startswith(b"name="):
                    modname = item[len(b"name="):].decode("latin1")
        if vermagic is None:
            self.fail("no vermagic in .modinfo")
        elif vermagic != EXPECT_VERMAGIC:
            self.fail("vermagic mismatch:\n    module: %r\n    kernel: %r"
                      % (vermagic, EXPECT_VERMAGIC))
        if modname is None:
            self.fail("no name= in .modinfo")

        # .plt / .init.plt (required because CONFIG_ARM_MODULE_PLTS is on)
        #
        # arch/arm/kernel/module.c module_frob_arch_sections() looks both sections up by
        # name and answers -ENOEXEC with "module PLT section(s) missing" if either is
        # absent. kbuild creates them from scripts/module.lds.S; a hand-linked module has
        # to emit them itself. This check was added after the device reported exactly that
        # message for a module that passed everything else modelled here.
        for needed in (".plt", ".init.plt"):
            if needed not in names:
                self.fail("missing %s -- kernel would answer -ENOEXEC "
                          "(\"module PLT section(s) missing\")" % needed)
            else:
                sh = shdrs[names[needed]]
                if not (sh["flags"] & 0x4):  # SHF_EXECINSTR
                    self.fail("%s is not executable (vendor modules have it as AX)" % needed)
                else:
                    self.note("%s present (%d bytes, AX)" % (needed, sh["size"]))

        # __versions (required because CONFIG_MODULE_FORCE_LOAD is off)
        vs = names.get("__versions")
        if vs is None:
            self.fail("missing __versions -- kernel would answer -ENOEXEC "
                      "(MODVERSIONS=y, MODULE_FORCE_LOAD=n)")
        else:
            size = shdrs[vs]["size"]
            if size % 64 != 0:
                self.fail("__versions size %d not a multiple of sizeof(modversion_info) 64" % size)
            else:
                self.note("__versions: %d entries" % (size // 64))

        # relocations
        reloc_types = {}
        for i, s in enumerate(shdrs):
            if s["type"] not in (SHT_REL, SHT_RELA):
                continue
            n = s["size"] // 8
            for k in range(n):
                off = s["offset"] + k * 8
                r_offset, r_info = struct.unpack_from("<II", b, off)
                rtype = r_info & 0xFF
                reloc_types[rtype] = reloc_types.get(rtype, 0) + 1
        bad = {t: c for t, c in reloc_types.items()
               if ARM_RELOC_NAMES.get(t, "R_ARM_%d" % t) not in ARM_SUPPORTED_RELOCS}
        if bad:
            desc = ", ".join("%s x%d" % (ARM_RELOC_NAMES.get(t, "R_ARM_%d" % t), c)
                             for t, c in bad.items())
            self.fail("unsupported relocation types: " + desc)

        # undefined symbols (informational: apd relocates them from kallsyms)
        symtab = names.get(".symtab")
        undef = []
        if symtab is not None:
            s = shdrs[symtab]
            stroff = shdrs[s["link"]]["offset"]
            count = s["size"] // 16
            for k in range(1, count):
                off = s["offset"] + k * 16
                st_name, st_value, st_size, st_info, st_other, st_shndx = \
                    struct.unpack_from("<IIIBBH", b, off)
                if st_shndx == 0:
                    end = b.find(b"\x00", stroff + st_name)
                    undef.append(b[stroff + st_name:end].decode("latin1"))
        self.note("undefined symbols: %d%s" % (len(undef),
                  (" (" + ", ".join(sorted(set(undef))[:6]) + " ...)") if undef else ""))

        self.note("vermagic: %r" % vermagic)
        self.note("module name: %r" % modname)

    def report(self):
        print("=== %s ===" % self.path)
        for n in self.notes:
            print("    " + n)
        if self.fails:
            print("  WOULD BE REJECTED:")
            for f in self.fails:
                print("    - " + f)
            return False
        print("  would pass every -ENOEXEC check modelled here")
        return True


def main(paths):
    # Exit non-zero when anything is rejected. Reporting the verdict only in the text
    # made this script useless to any caller that checks the exit status -- including the
    # offline check suite, where it therefore "passed" unconditionally.
    ok = 0
    for p in paths:
        c = Checker(p)
        c.run()
        if c.report():
            ok += 1
        print()
    print("%d / %d pass" % (ok, len(paths)))
    if ok != len(paths):
        raise SystemExit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
