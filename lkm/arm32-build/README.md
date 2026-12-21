# armv7 (AArch32) 手工构建链

这些脚本把本仓库的 `lkm/` 与 `kernel/base/hook.c` 编译成 **armv7 内核模块**，用于
bootloader 锁死、无法刷 boot 的设备（XTC Z11 / Z12，Linux 5.4.210-perf）。

## 为什么需要它

- `lkm/Kbuild` 依赖内核源码树 + DDK 容器，Docker 镜像只提供 arm64 GKI 目标；
- Z11/Z12 是 32 位 ARM，没有对应的 KMI；
- 但这些内核开了 **`CONFIG_IKHEADERS=y`**，镜像里内嵌了完整的 kheaders tar。

于是不用内核树、不用 kbuild：把 kheaders 解出来当 include 树，用
`arm-linux-gnueabi-gcc` 直接编译，再自己生成 kbuild 由 modpost 生成的三样东西。

## 与 kbuild 的差异（三样手工产物）

| 正常 kbuild | 这里 |
|---|---|
| `.modinfo` 含 `name=` / `vermagic=` / `license=` | 手写在 `kp_lkm_mod.c`（`MODULE_INFO`） |
| `.gnu.linkonce.this_module`（modpost 生成） | 手写，尺寸断言 == `sizeof(struct module)` |
| `__versions`（来自 Module.symvers） | 手写，用目标内核的 `module_layout` CRC |

`__versions` 是**必须**的：这些内核是 `CONFIG_MODVERSIONS=y` + `CONFIG_MODULE_FORCE_LOAD=n`，
没有 `__versions` 段时 `check_version()` 会走 `try_to_force_load()`，而它在 FORCE_LOAD
关闭时直接返回 `-ENOEXEC`。CRC 不是猜的——同一内核的官方厂商模块里就有，逐字节一致。

## 用法

```sh
# 最小加载测试模块（只引用 printk）
KH=/tmp/kH bash build-arm32.sh

# 完整 LKM
KH=/tmp/kH bash link-lkm.sh

# 变体
EXTRA_DEFS=-DKP_LKM_NO_SUCOMPAT_HOOK=1 OUT=/tmp/sc OUTKO=/tmp/sc.ko KH=/tmp/kH bash link-lkm.sh
EXTRA_DEFS=-DKP_LKM_PROBE_ONLY=1       OUT=/tmp/pb OUTKO=/tmp/pb.ko KH=/tmp/kH bash link-lkm.sh
```

`KH` 指向解开的 kheaders 树（来自目标设备 boot 镜像）。脚本里的绝对路径
（`/mnt/e/Apatch For XTC/...`）是当时工作区的布局，换环境时改 `KH`/`LKM`/`KP` 三个变量即可。

## 关键实现点

- `patch_memory.c` 的 armv7 后端：`set_memory_rw` → `probe_kernel_write` →
  `set_memory_ro` → `flush_icache_range`（ARM32 的该函数返回 void，不能用在条件里）
- `kernel/base/hook.c` 本身已含 ARM32 分支（指令分类 + `ldr pc,[pc,#-4]` 绝对跳转），
  由 `hook_engine.c` 直接 include，不需要为 LKM 重写
- `__NR_supercall` 由 `scdefs.h` 按架构给出（arm32 = 394；arm32 的 45 是 `sys_brk`）
- `KP_REGS()` 屏蔽 `pt_regs.regs`(arm64) 与 `.uregs`(arm32) 的差异
- `kp_symnames.c` 把运行时解析的符号清单编进 `.kp_symnames` 段，供 apd 的
  `ksym-check` 预检读取，避免清单与调用点脱节
- `lkm/kpm/`（KPM 加载器）也编入 armv7：
  - `relo.c` 的 arm32 分支用 `Elf32_Rel`（SHT_REL，addend 在被打补丁的字里）实现
    `R_ARM_ABS32` / `R_ARM_MOVW_ABS_NC` / `R_ARM_MOVT_ABS` / `R_ARM_CALL` /
    `R_ARM_JUMP24` / `R_ARM_PC24`，并保留 +/-32MB 分支范围检查（外部内核调用必须
    `-mlong-calls`，见 `kpms/kpm-arm32.mk`）
  - `module.c` 按 `EM_ARM` 校验 ELF、用 `module_alloc`+`set_memory_x`+`__flush_icache_all`
    装载 KPM；arm32 无 BTI/KCFI，跳过 arm64 的 `bti c` trampoline（`kallsyms_on_each_symbol`
    直接回调）
  - `symbols.c` 的兼容符号表在 armv7 上同样可用；`pgtable_entry` 按 2 级短描述符
    返回 L1 槽位（与 kpimg 的 arm32 `pgtable_entry` 同语义）
  - KPM 侧用 armv7 的 `kptools` 打包（`KP_KPM_ELF32=1` → ELF32/EM_ARM/SHT_REL），
    示例见 `kpms/demo-hello` 的 `TARGET_COMPILE=arm-linux-gnueabi-`

## 已知限制

- armv7 KPM 必须是 **armv7 版**（ELF32/EM_ARM）并带 `-mlong-calls` 编译；现成的
  arm64 GKI KPM 不能加载。
- `lkm/kpm/symbols.c` 的兼容符号表与 arm64 LKM 相同：`kf_*`、`compat_*`、
  `hook_wrap`/`unhook`、`printk`/`kallsyms_*`/`pgtable_entry` 等可用；
  `demo-syscallhook` 里 arm64 时代的名字（`inline_wrap_syscalln`、`fp_*`、
  `tpidrprw_is_current`）未在 LKM 兼容表里，需按 LKM 的命名改（`hook_syscalln` 等）。
- `kp_kpm_stub.c` 是 KPM 未移植时的历史占位，**不再参与链接**。
