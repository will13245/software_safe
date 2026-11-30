# 个人开发过程与 Git 证据对照表

## 一、阶段与提交对照

| 阶段 | 内容 | 主要文件 | 提交信息 |
| --- | --- | --- | --- |
| 基线 | 授权范围、依赖锁、许可证与第三方清单 | `scope.md`、`.gitignore`、`LICENSE`、`NOTICE.md`、`requirements.txt` | `chore: initialize project scaffold with authorized scope` |
| 被测目标（基线） | 本人开发的本地目标，故意保留可修复的配置缺陷 | `target_app/app.py` | `feat(target): add local authorized target app with baseline config` |
| 平台核心 | 范围门禁、解析、指纹、仓储、状态机、对比、界面 | `vulnplatform/`、`app.py` | `feat(platform): add scope gate parser fingerprint repository and workflow` |
| 扫描与证据 | ZAP 驱动、导入/对比/复核/脱敏脚本、脱敏报告 | `scripts/`、`reports/redacted/` | `feat(scan): add zap driver import compare review and redaction scripts` |
| 测试 | 46 项 pytest | `tests/` | `test: add 46 pytest cases for scope parsing dedup workflow and fix` |
| 文档 | README（含法律警告）、实验报告、复核记录、指纹反例 | `README.md`、`docs/` | `docs: add readme experiment report review log and fingerprint notes` |
| 修复 | 补安全响应头、加固 Cookie、输出转义 | `target_app/app.py` | `fix(target): add security headers and harden session cookie` |
| 证据 | 测试日志、对比结果、Git 日志 | `artifacts/` | `chore: add test and evidence artifacts` |

## 二、提交数说明

- 要求：至少 5 个可解释的非合并 Commit。
- 实际：8 个非合并提交，覆盖基线、被测目标、平台核心、扫描脚本、测试、文档、修复与证据。

## 三、Issue 与 PR

| 类型 | 说明 |
| --- | --- |
| Issue 1 | 授权范围与白名单门禁：目标、禁止动作、重定向处理 |
| Issue 2 | 稳定指纹与跨批次去重：字段选择、反例、批次历史 |
| Issue 3 | 修复与复扫闭环：修复范围、回归测试、Verified 证据条件 |
| PR | `feat: vulnerability management platform with authorized zap scan loop`，关联上述 Issue，附 46 项测试与 before/after 证据 |

## 四、可重复执行的验收命令

```powershell
git log --oneline --graph --decorate --all -n 30
git shortlog -sne HEAD
git remote -v
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m scripts.report_compare --before 1 --after 2
```

## 五、证据文件位置

| 证据 | 位置 |
| --- | --- |
| 授权 scope 与扫描命令 | `scope.md`、`README.md`、`artifacts/tests/pytest.log` |
| before/after 报告（脱敏）与哈希 | `reports/redacted/`、README 实测表 |
| 人工复核 7 条与实际覆盖 | `docs/人工复核记录.md`、`docs/reviews.json` |
| 一条漏洞到修复与复扫的完整链 | 10020 `GET /`：before → Confirmed → 修复提交 → after 缺失 → Verified |
| 复扫对比结果 | `artifacts/compare.json` |
| 测试日志 | `artifacts/tests/pytest.log` |
| Git 日志 / 贡献 / 远程 | `artifacts/git/` |
