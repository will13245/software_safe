# 软件安全检测与漏洞管理平台

> ## ⚠️ 法律与授权范围警告（请先阅读）
>
> - 本平台**只允许**扫描本人自建、仅绑定 `127.0.0.1` 的课程实验目标（`http://127.0.0.1:8002`）。
> - **禁止**扫描任何公网域名、公网 IP，或未经教师书面单独授权的 RFC1918 私网地址。
> - **禁止**主动扫描（`ascan`）、漏洞利用、暴力破解、数据抓取。
> - 平台在任何请求发出**之前**强制执行白名单校验（`vulnplatform/scope.py`），越界目标直接拒绝。
> - 报告可能包含 URL、参数、Cookie 片段，提交前必须脱敏（`scripts/redact.py`）。
> - 紧急停止：关闭 ZAP 进程与目标服务（见文末「紧急停止」）。

一个把 ZAP 扫描结果变成可追踪风险的本地平台：**授权白名单 → 被动扫描 → 告警解析与去重 → 人工复核 → 分级指派 → 修复 → 复扫对比 → Verified 关闭**，全程用 SQLite 留痕。

> 课程实验07 交付物。按本人要求**未制作 PPT**。

## 目标用户与问题场景

- 面向需要把安全扫描结果落成工作流的小团队/个人开发者。
- 痛点：扫描器一次能报几十条告警，但「哪条是真的」「谁负责」「修完真的没了吗」没人能回答。
- 本平台把这三个问题变成数据结构：稳定指纹去重、状态机约束、复扫证据才允许 Verified。

## 技术栈与固定版本

| 组件 | 版本 | 许可证 |
| --- | --- | --- |
| OWASP ZAP | **2.17.0**（Crossplatform ZIP） | Apache-2.0 |
| Java | 17.0.11（本机 JDK，实测可运行 ZAP 2.17.0） | GPLv2+CE |
| Python | 3.12.7 | PSF |
| Streamlit | 1.50.0 | Apache-2.0 |
| Flask（被测目标） | 3.1.2 | BSD-3-Clause |
| SQLite | Python 内置 | Public Domain |
| Requests / pytest | 2.32.3 / 8.3.5 | Apache-2.0 / MIT |

完整锁定见 `requirements.lock.txt`。

## 系统架构

```mermaid
flowchart LR
  S[scope.md 授权范围] --> G{白名单校验}
  G -->|拒绝| X[停止并记录]
  G -->|允许| Z[ZAP 被动扫描 127.0.0.1:8002]
  Z --> B[before.json / before.html]
  B --> P[解析 site→alerts→instances]
  P --> F[稳定指纹去重]
  F --> DB[(SQLite findings/batches/appearances/reviews)]
  DB --> UI[Streamlit 平台]
  T[target_app 源码] -->|修复提交| FIX[fix commit]
  FIX --> Z2[ZAP 复扫 after]
  Z2 --> A[after.json / after.html]
  A --> C[按指纹对比 新增/未变/关闭]
  C --> V[Verified 需 Commit + 复扫缺失]
```

**数据归属**：扫描器只负责产生告警；漏洞、状态、负责人、修复证据全部由本平台自己的 SQLite 维护，不把 ZAP 报告当成平台。

## 目录结构

```
software_safe/
├─ scope.md                 # 授权范围、白名单、禁止动作、紧急停止
├─ target_app/              # 被测应用（本人开发，仅绑 127.0.0.1:8002）
├─ vulnplatform/            # 平台核心
│  ├─ scope.py              # 白名单与重定向校验
│  ├─ parser.py             # ZAP Traditional JSON 解析（含 HTML 净化）
│  ├─ fingerprint.py        # 稳定指纹
│  ├─ db.py / repository.py # SQLite 与导入去重
│  ├─ workflow.py           # 状态机 + Verified 证据约束
│  └─ diff.py               # 复扫对比
├─ app.py                   # Streamlit 平台界面
├─ scripts/                 # 扫描、导入、对比、复核、脱敏
├─ reports/redacted/        # 脱敏后的 before/after 报告
├─ tests/                   # 46 项 pytest
├─ docs/                    # 实验报告、复核记录、指纹反例、Git 证据
└─ requirements.txt / .lock
```

## 环境要求

```powershell
java -version      # 17 或 21
python --version   # 3.12
node --version     # 不需要；本项目不使用 Node
```

ZAP 2.17.0 需从官方 Release 下载 Crossplatform ZIP 并解压到 `tools/`（`tools/` 不入库）：

```powershell
# 已下载的文件结构：
# tools/ZAP_2.17.0/zap-2.17.0.jar
```

## 安装与初始化

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 运行（三个进程）

```powershell
# 1) 被测目标（仅本机）
.\.venv\Scripts\python.exe target_app\app.py        # http://127.0.0.1:8002

# 2) ZAP 守护进程（随机/本地 API Key，只绑回环）
$env:ZAP_API_KEY = "lab-key-2026"
java -Xmx512m -jar tools\ZAP_2.17.0\zap-2.17.0.jar -daemon -silent `
  -host 127.0.0.1 -port 8081 -dir data\zap -config api.key=lab-key-2026

# 3) 管理平台
.\.venv\Scripts\streamlit.exe run app.py           # http://localhost:8501
```

### 扫描 → 导入 → 对比

```powershell
# 扫描（自动过白名单；越界目标退出码 2）
.\.venv\Scripts\python.exe -m scripts.zap_scan --target http://127.0.0.1:8002 --label before

# 导入（按稳定指纹去重）
.\.venv\Scripts\python.exe -m scripts.import_report reports\raw\zap-before.json --name before --role before

# 复扫后导入并对比
.\.venv\Scripts\python.exe -m scripts.zap_scan --target http://127.0.0.1:8002 --label after
.\.venv\Scripts\python.exe -m scripts.import_report reports\raw\zap-after.json --name after --role after
.\.venv\Scripts\python.exe -m scripts.report_compare --before 1 --after 2
```

### 停止与紧急停止

- 正常停止：各终端 `Ctrl+C`。
- **紧急停止**：`Stop-Process -Name java`（ZAP）→ `Stop-Process -Name python` 或关闭目标终端。
- 清理：删除 `data/`（含 ZAP 会话与 SQLite），删除 `reports/raw/`，轮换 ZAP API Key。

## 演示数据与完整 Demo

- 被测目标只有 4 个页面/接口与 3 条虚构商品数据，无真实个人信息。
- Demo 路径：
  1. 打开平台，首页即显示**授权范围警告**与白名单；
  2. 「导入报告」上传 `reports/redacted/zap-before.redacted.json`，批次名 `before`；
  3. 「风险总览」看到 17 条漏洞（Medium 6 / Low 10 / Info 1）；
  4. 「漏洞处置」任选一条，填负责人与理由，状态改为 `Confirmed`；
  5. 目标修复后复扫，导入 `after`，在「复扫对比」看到 **关闭 12 / 新增 0 / 未变 5**；
  6. 对已修复项填写修复 Commit，状态走到 `Resolved` 后尝试 `Verified`——只有复扫不再出现才允许。

## 测试

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

| 文件 | 项数 | 覆盖 |
| --- | --- | --- |
| `tests/test_scope.py` | 10 | 白名单、公网/私网、端口、协议、凭据、重定向 |
| `tests/test_parser.py` | 10 | 结构解析、HTML 净化、缺字段、无实例回退、坏 JSON |
| `tests/test_dedup.py` | 8 | 重复导入、查询值不变指纹、参数名/方法变化、批次历史 |
| `tests/test_workflow.py` | 10 | 合法/非法迁移、Verified 三重证据、复核留痕 |
| `tests/test_compare.py` | 2 | 新增/未变/关闭、风险变化 |
| `tests/test_fix_regression.py` | 6 | 修复后功能不退化 + 安全头/Cookie 加固/输入转义 |

**实测**：`46 passed`。

## 实测扫描结果（2026-11-30）

| 批次 | ZAP 版本 | 告警类型 | 实例数 | JSON SHA256 |
| --- | --- | --- | --- | --- |
| before | 2.17.0 | 7 | 17 | `f44891ae359bdbdd78084882b5e84e389e4eec2b2e37dae371547abb8c4c3ba6` |
| after | 2.17.0 | 2 | 5 | `ad1fb701a6263fd7071bde4205bf5d2d09556f7a368c25c07a9cf86a3f69e516` |

- before 告警：`10038` CSP 缺失、`10020` 缺少防点击劫持、`10021` 缺 nosniff、`10010` Cookie 无 HttpOnly、`10054` Cookie 无 SameSite、`10036` Server 版本泄露、`10112` 会话特征（信息性）。
- after：仅剩 `10036`（4 实例）与 `10112`（1 实例）。
- 对比：**已关闭 12｜新增 0｜未变 5｜风险变化 0**。
- 覆盖说明：两轮均使用同一组 4 个种子 URL、同一 ZAP 版本与默认被动规则集；未启用爬虫与主动扫描。

## 二次开发内容（与上游基线的差异）

ZAP 只提供扫描与报告；以下为本人实现：

1. **扫描前白名单门禁**：`Scope.validate()` 校验协议/主机/端口/凭据，重定向跨主机直接拒绝；`zap_scan.py` 在发请求前调用，越界退出码 2。
2. **稳定指纹**：`规则ID + 方法 + 规范化 origin + 路径 + 参数名` 的 SHA256，剔除查询值与批次号，重复导入不增殖。
3. **批次级风险快照**：`appearances` 保存每批次的风险等级，支撑「风险变化」比较（初版只存当前值，无法对比，已修正）。
4. **状态机强制证据**：`Verified` 必须同时满足「有修复 Commit」「指定复扫批次」「该指纹在复扫批次缺失」「修复前出现过」。
5. **报告脱敏**：Cookie/Token/Authorization 正则替换后才允许入库。
6. **HTML 净化**：解析时把告警描述中的 HTML 转纯文本，避免把扫描证据当可信 HTML 渲染。

## 关键机制说明

- **指纹**：`sha256(pluginid|METHOD|scheme://host:port|path|param)[:32]`（详见 `docs/指纹设计与反例.md`）。
- **状态定义**：`New → Confirmed → In Progress → Resolved → Verified`；`False Positive` 与 `Accepted Risk` 为旁路终态；`Verified` 为唯一可信关闭。
- **ZAP 报告目录**：`reports/raw/`（不入库）、`reports/redacted/`（入库）。
- **ZAP API Key**：随机值经环境变量传入，不写入代码、不入库、不进浏览器。
- **数据清理**：演示后删除 `data/`、轮换 API Key、清理测试会话。

## 个人开发记录

见 `docs/个人开发过程与Git证据.md`；人工复核见 `docs/人工复核记录.md`；实验报告见 `docs/实验报告.md`。

## 上游与第三方

见 `NOTICE.md`。

## 已知限制

- 仅被动扫描：不检测需要主动探测的漏洞（如反射型 XSS），报告条数少不代表系统安全。
- `10036` Server 版本泄露与 `10112` 信息性识别保留为「接受风险」与「误报」，已在复核记录中说明理由。
- 单机 SQLite，不适合多人并发写；无鉴权与审计日志。
- 目标为 HTTP，故 Cookie 未开启 `Secure`；生产必须启用 HTTPS。
- 未实现 SLA、PR 链接、DefectDojo/SARIF 适配等拓展项。
