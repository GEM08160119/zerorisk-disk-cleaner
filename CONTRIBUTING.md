# Contributing to ZeroRisk Disk Cleaner

欢迎提交 Issue 与 Pull Request！本项目坚持**零外部运行时依赖（纯 Python 3.10+ 标准库）**与**安全护栏优先**原则。

## 本地开发与测试

```powershell
git clone https://github.com/GEM08160119/zerorisk-disk-cleaner.git
cd zerorisk-disk-cleaner
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
```

## 提交规则

1. **新增清理白名单规则**（`src/zerorisk_disk_cleaner/rules/builtin_rules.json`）：
   - 必须明确指定 `process_guards`（运行中进程保护）与合理的 `min_age_hours`；
   - 绝不能波及应用配置、账号登录态、用户文档或活跃安装维护目录。
2. **任何涉及文件删除/移动的改动**：
   - 必须保留 `--dry-run` 默认只读行为；
   - 必须通过 `SecurityGuard` 二次审计并附带沙箱单元测试（覆盖重解析点与黑名单拦截）。
3. **禁止在代码、注释、示例与测试用例中提交任何个人隐私路径、真实用户名或凭证信息**。
