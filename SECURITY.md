# 安全政策（Security Policy）

**ZeroRisk Disk Cleaner** 的首要设计目标是**零破坏、零越权、零登录态误删**。

## 四大安全防线

1. **CWE-59 重解析点与符号链接防护**：所有扫描与删除路径在底层通过 Win32 `FindFirstFileExW` / `GetFileAttributesW` 显式检测 `FILE_ATTRIBUTE_REPARSE_POINT (0x400)`，严禁跟随 NTFS 符号链接或目录联接（Junction），彻底防范权限提升与跨目录误删。
2. **凭证与登录态绝对黑名单**：内置拦截规则禁止触碰 `Local Storage`、`IndexedDB`、`Cookies`、`Partitions`、`Login Data`、`KeyStore`、`.ssh`、`.env`、`Autodesk\WI`、`Windows\Installer` 等高敏感目录与文件。
3. **默认只读 + 软删可回滚**：所有破坏性子命令默认强制处于 `--dry-run` 只读模式；执行清理默认走 Windows 回收站或可一键回滚的 `--quarantine` 隔离区（附 `manifest.json`），永久硬删除必须同时显式传入 `--execute --hard-delete --yes-i-understand`。
4. **最小权限原则（PoLP）**：严禁绕过 UAC 或修改系统 ACL 强删受保护目录；检测到以管理员权限运行时自动给出降级提示。

## 漏洞上报

如果你发现任何可能绕过上述安全护栏的边界条件、路径穿越问题或误删风险，请通过 GitHub Security Advisories 或 Issue 提交复现步骤，我们会优先响应并补充回归测试。
