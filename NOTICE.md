# 第三方来源与许可证说明

## 上游开源项目

| 项目 | 仓库 | 固定版本 | 许可证 | 本项目的使用方式 |
| --- | --- | --- | --- | --- |
| OWASP ZAP | https://github.com/zaproxy/zaproxy | 2.17.0（Crossplatform ZIP） | Apache-2.0 | 被动扫描与报告生成，未修改源码 |
| Streamlit | https://github.com/streamlit/streamlit | 1.50.0 | Apache-2.0 | 漏洞管理平台界面 |
| Flask | https://github.com/pallets/flask | 3.1.2 | BSD-3-Clause | 被测目标应用 |
| Requests | https://github.com/psf/requests | 2.32.3 | Apache-2.0 | 调用 ZAP API |
| pytest | https://github.com/pytest-dev/pytest | 8.3.5 | MIT | 自动化测试 |

## 运行环境

| 组件 | 版本 | 说明 |
| --- | --- | --- |
| Java | 17.0.11（本机 JDK） | 运行 ZAP 2.17.0（实测可用；PDF 建议 21） |
| Python | 3.12.7 | 平台与被测应用 |

## 未采用的上游方案

实验指导书提到的 **DefectDojo**（BSD-3-Clause）与 **Juice Shop**（MIT）本次未部署：

- DefectDojo 完整栈资源占用高，课程使用轻量 Streamlit + SQLite 平台；
- Juice Shop 是教学靶场，其漏洞不能作为本人修复成果，故不作为被测目标。

## 数据与产物

- `target_app/` 为本人编写的演示应用，业务数据全部虚构；
- `reports/redacted/` 内的报告已脱敏，可直接入库；
- `reports/raw/` 与 `data/` 为本地运行时产物，不入库；
- `scope.md`、`docs/*` 为本人在本实验中撰写。

## 个人实现范围

- 授权白名单校验（`vulnplatform/scope.py`）；
- ZAP 报告解析（`vulnplatform/parser.py`）与稳定指纹（`vulnplatform/fingerprint.py`）；
- 批次/漏洞/复核的 SQLite 仓储与去重（`vulnplatform/repository.py`）；
- 状态机与 Verified 证据约束（`vulnplatform/workflow.py`）；
- 复扫比较（`vulnplatform/diff.py`）；
- Streamlit 平台（`app.py`）、扫描与脱敏脚本（`scripts/`）；
- 46 项自动化测试（`tests/`）。

未修改 ZAP 源码，未把扫描器自带规则或框架能力写成本人成果。
