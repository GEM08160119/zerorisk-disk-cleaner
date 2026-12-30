<div align="center">

# ZeroRisk Disk Cleaner (`zdc`)

**绝对安全优先的 Windows 智能硬盘体检、SHA-256 精准去重、系统根因诊断与无损迁移工具箱**

[![Author: G.E.M.Tao](https://img.shields.io/badge/Author-G.E.M.Tao-orange.svg)](https://github.com/GEM08160119)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](pyproject.toml)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](https://www.microsoft.com/windows)

[English Documentation](README_EN.md) · [安全政策 (Security Policy)](SECURITY.md) · [配套 AI Agent Skill](skills/zerorisk-disk-cleaner/SKILL.md)

</div>

---

## 为什么做这个项目？

市面上的传统磁盘清理工具普遍存在三大隐患：
1. **黑盒盲删**：容易误删软件登录态（`Local Storage` / `IndexedDB` / `Partitions`）、活跃安装包维护目录（如 `Autodesk\WI`）甚至个人资料，而且删完无法回滚；
2. **忽略系统安全红线**：提权递归清理用户可写目录时，如果不校验 NTFS 重解析点（Junction / Symlink），极易触发 **CWE-59 重解析点劫持**；
3. **只扫表面垃圾、查不出真凶**：很多时候 C 盘反复爆满不是 Temp 垃圾，而是同步软件内存泄露 + `.odl` 日志风暴把 `pagefile.sys` 撑爆，或者误改虚拟内存导致 `CommitLimit` 过低引发闪退。

**ZeroRisk Disk Cleaner** 沉淀自真实高强度 Windows C 盘 / D 盘 / 外置机械硬盘深度清理与故障排查实战，将**「先只读体检 → 四大安全防线预审 → 人工确认 → 校验驱动执行 → 验收可回滚」**工程化为**纯 Python 标准库、零第三方依赖**的开源 CLI 工具与 AI Agent Skill。

---

## 核心特性与安全红线

- **默认只读预演（Audit-First）**：所有涉及清理或迁移的命令默认处于 `--dry-run` 只读模式，不改写任何文件；真正执行必须显式传 `--execute`，永久硬删除需额外双重确认 `--hard-delete --yes-i-understand`。
- **四大安全防线引擎（`SecurityGuard`）**：
  - **CWE-59 重解析点防护**：底层调用 Win32 `FindFirstFileExW` + `\\?\` 超长路径前缀，显式跳过 `FILE_ATTRIBUTE_REPARSE_POINT (0x400)` 与 OneDrive 云端占位符（`0x1000 / 0x40000 / 0x400000`），不触发云盘回源下载、不跟随符号链接。
  - **凭证与登录态绝对黑名单**：自动拦截系统核心目录、`Local Storage`、`IndexedDB`、`Cookies`、`Partitions`、`Login Data`、`.ssh`、`.env`、`Autodesk\WI` 等敏感路径。
  - **运行中进程锁感知**：关联应用正在运行时自动跳过其缓存，避免损坏正在写入的状态库。
  - **显式豁免与可逆回滚**：原生支持 `--exclude-name` / `--exclude-path`（全程不进入扫描）；支持 Windows 回收站软删或 `--quarantine` 隔离区 + `manifest.json` 一键 `restore` 恢复。
- **三级漏斗 SHA-256 精准去重（HDD / SSD 自适应）**：
  - 专治老手机导入/重复下载产生的 `IMG_0001 (1).MOV` 副本（`--mode suffix-copies`）：严格验证**同目录原件存在 + 字节长度一致 + 头尾 16KB/全量 SHA-256 100% 匹配**才标记为可清理，孤立的带括号文件绝不误删。
  - 默认启用 HDD 顺序单线程模式防止机械硬盘磁头剧烈抖动；SSD/NVMe 可加 `--ssd` 开启多线程加速。
  - 支持跨盘镜像一致性核验（`mirror-check`）：删除外置硬盘备份前，逐文件验证本地主盘是否已有 100% 一致的副本。
- **损坏临时文件 Magic Bytes 精准识别**：自动识别压缩中途崩溃留下的废文件（例如头部 24 字节校验区全零的损坏 7z `.tmp` 文件）。
- **Windows 深度只读诊断（`diagnose`）**：一键排查 `pagefile.sys` / `hiberfil.sys` 异常、虚拟内存 `CommitLimit` 余量、近 7 天 `Event ID 2004`（内存不足事件）与 `OneDrive` `.odl` 日志风暴。
- **大目录无损跨盘迁移（`migrate`）**：前置校验无重解析点与云占位符、目标盘预留安全余量 → `robocopy` 镜像复制 → **Win32 长路径逐文件相对路径与精确字节 100% 零误差核验** → 可选移除源目录并自动创建 `.lnk` 快捷方式。

---

## 快速安装

要求：**Python 3.10+**（**零第三方依赖**，仅使用标准库与 Windows 原生 Win32 API）。

```powershell
git clone https://github.com/GEM08160119/zerorisk-disk-cleaner.git
cd zerorisk-disk-cleaner
python -m pip install --no-deps -e .
```

也可以免安装直接运行模块：

```powershell
$env:PYTHONPATH = "src"
python -m zerorisk_disk_cleaner --help
```

---

## 常用命令示例

### 1. 只读扫描磁盘（并彻底跳过指定文件夹）

```powershell
zdc scan E:\ --exclude-name "MyVideoArchive"
```

导出 Markdown 或 JSON 体检报告：

```powershell
zdc scan E:\ --exclude-name "MyVideoArchive" --output report.md
zdc scan E:\ --json --output report.json
```

### 2. Windows 系统盘与虚拟内存健康诊断（纯只读）

```powershell
zdc diagnose --drive C:\
```

> **实战避坑提醒**：不要在压低 C 盘 `pagefile.sys` 上限（例如 4 GB）的同时仅依赖 D 盘设置“系统管理”，某些 Windows 11 环境下重启后内核不会激活 D 盘页面文件，导致总 `CommitLimit` 被锁死引发卡顿与 `0xc00001ad` 闪退。`zdc diagnose` 会主动检测该风险并给出预警。

### 3. 精准查重与可回滚清理

```powershell
# 第一步：只读核验同目录 `xxx (1).ext` 重复副本（默认 dry-run，不删任何文件）
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies

# 第二步：确认无误后，移入可一键还原的隔离区（附 manifest.json）
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies --execute --quarantine "E:\_zdc_quarantine"

# 如需反悔，随时一键完整恢复
zdc restore "E:\_zdc_quarantine\run_20261229T140000Z\manifest.json"
```

全目录三级漏斗查重（SSD 开启多线程 + 全量 SHA-256）：

```powershell
zdc dedup "D:\Archives" --mode all-duplicates --min-mb 10 --ssd --full-hash
```

### 4. 跨盘备份一致性核验

清理外置硬盘前，确认里面的目录在本地主盘是否已经 100% 备份：

```powershell
zdc mirror-check "E:\ConcertVideos" "D:\MediaLibrary"
```

### 5. 内置安全缓存体检与清理（自动保护登录态与运行中进程）

```powershell
# 只读预演（查看可清理的 Temp >72h、pip/uv/npm/VS Code VSIX 缓存、OneDrive .odl 日志）
zdc clean

# 执行清理（默认移入 Windows 回收站，安全可恢复）
zdc clean --execute
```

### 6. 大目录无损跨盘迁移 + 自动建快捷方式

```powershell
# 第一步：只读前置体检（检查空间余量、重解析点与云端占位符）
zdc migrate "C:\Users\Demo\Desktop\LargeResearch" "D:\LargeResearch"

# 第二步：执行复制 + 100% 字节级逐文件校验 + 校验通过后删源并在原处建 .lnk 快捷方式
zdc migrate "C:\Users\Demo\Desktop\LargeResearch" "D:\LargeResearch" --execute --remove-source --create-shortcut
```

---

## 配套 AI Agent Skill 集成

仓库内置 [skills/zerorisk-disk-cleaner/SKILL.md](skills/zerorisk-disk-cleaner/SKILL.md)，你可以直接复制到 Antigravity / Claude Code / Codex 等 AI 助手的 Skills 目录中，让 AI 严格遵守「只读摸底 → 四大防线预审 → 分级人工确认 → 校验执行 → 收尾验收」的零风险清理纪律。

---

## 项目结构

```text
zerorisk-disk-cleaner/
├── src/zerorisk_disk_cleaner/
│   ├── win32_fs.py          # Win32 FindFirstFileExW 长路径遍历、CWE-59 重解析点防护、回收站软删
│   ├── security.py          # 四大安全防线护栏、登录态黑名单、进程检测、损坏文件 Magic Bytes 识别
│   ├── scanner.py           # 高速磁盘体检分析器（支持 --exclude 彻底跳过）
│   ├── dedup.py             # 三级漏斗 SHA-256 查重与跨目录镜像一致性核验
│   ├── diagnose.py          # Windows 虚拟内存/CommitLimit/Event 2004/OneDrive 日志风暴只读诊断
│   ├── migrator.py          # robocopy + 逐文件零误差字节核验 + .lnk 快捷方式无损迁移
│   ├── cleaner.py           # 默认 dry-run 清理引擎、隔离区回滚与 JSON 审计日志
│   ├── cli.py               # 统一命令行入口 (`zdc`)
│   └── rules/builtin_rules.json
├── skills/zerorisk-disk-cleaner/SKILL.md
├── tests/test_core.py       # 沙箱自动化单元测试（含 NTFS Junction CWE-59 实测）
├── .github/workflows/ci.yml # GitHub Actions Windows 多版本 Python CI
└── pyproject.toml
```

---

## 运行测试

```powershell
python -m unittest discover -s tests -v
```

---

## 作者

- **Author**：**G.E.M.Tao**（[@GEM08160119](https://github.com/GEM08160119)）

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
