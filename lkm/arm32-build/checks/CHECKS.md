真正的离线检查套件
==================

## 怎么用

    wsl -- bash "port/offline-checks.sh"      # 9 项，任一项失败则退出码非零
    wsl -- bash "port/negative-controls.sh"   # 6 项负对照，证明检查能失败

## offline-checks.sh（9 项）

  1. loader 接受性：复现内核所有 -ENOEXEC 检查，含 52 个官方模块作阳性对照
  2. 可复现性：用仓库里的构建链重建三个变体，与交付包逐字节比对
  3. vermagic / this_module / __versions 与厂商模块断言一致
  4. transit body 尺寸在 TRANSIT_INST_NUM (192 words) 之内
  5. .kp_symnames 段存在于每个变体，且首条目正确
  6. hook 诊断字符串已编入每个变体
  7. 校验器退出码与判决一致
  8. 设备脚本语法（sh -n）
  9. Z9 产物哈希与记录一致（不倒退）

## 负对照（negative-controls.sh，6 项）

| 检查 | 喂的错误输入 | 必须 |
|---|---|---|
| validate-module | arm64 GKI 模块 | 拒绝 |
| compare-stock | 同上，对照真实厂商模块 | 拒绝 |
| symnames-check | 无 .kp_symnames 段的模块（bootstrap） | 拒绝 |
| transit-check | 无 trampoline 的模块（bootstrap） | 拒绝 |
| log-strings-check | 无 hook 诊断字符串的模块（bootstrap） | 拒绝 |
| repro-committed | 交付件改一个字节 | 报告 DRIFT |

未覆盖：Z9 哈希检查（读的是真实预发布产物，构造负对照需要改动它们）。

## 为什么需要负对照

第一版跑出来时 `validate-module` **通过了 arm64 模块**。原因不是判断错——它在文本里
正确列出了 5 个问题、"0 / 1 pass"——而是**退出码恒为 0**，任何靠 exit code 的自动化
都看不见结论。

同类问题另外三个脚本（compare-stock / symnames-check / log-strings-check）也是"只打印
不断言"，exit code 恒 0，属于空洞通过。

这类问题比"检查发现 bug"危险得多：它让检查结果本身变成假象，而结论会被拿去当作依据。

现在的规则：

  * 每个检查必须用 exit code 表达结论
  * 每个检查必须有负对照，且负对照必须通过
  * 负对照未覆盖的检查，其结论要标明"未做负对照"

## 当前结果

    offline-checks.sh    : 9 passed, 0 failed
    negative-controls.sh : all 6 negative controls behaved

## 环境相关说明

脚本内路径是当时工作区的布局（/mnt/e/Apatch For XTC/...）。换环境时改各脚本顶部的
P / D / KH 变量即可。构建链的正式副本在 KernelPatch 仓库 `lkm/arm32-build/`。
