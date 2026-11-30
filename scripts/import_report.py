"""把 ZAP JSON 报告导入本地漏洞库（命令行，便于留证据）。

用法：
    python -m scripts.import_report reports/raw/zap-before.json --name before --role before
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.parser import load_report
from vulnplatform.repository import FindingRepository, file_sha256


def main() -> int:
    parser = argparse.ArgumentParser(description="导入 ZAP 报告")
    parser.add_argument("report", help="ZAP Traditional JSON 报告路径")
    parser.add_argument("--name", required=True, help="批次名（唯一）")
    parser.add_argument("--role", default="before", choices=["before", "after", "adhoc"])
    parser.add_argument("--db", default=None, help="数据库路径")
    args = parser.parse_args()

    path = Path(args.report)
    report = load_report(path)
    repository = FindingRepository(args.db)
    try:
        result = repository.import_report(
            report,
            batch_name=args.name,
            role=args.role,
            report_sha256=file_sha256(path),
        )
    finally:
        repository.close()

    print(f"批次 {result['batch_name']}（id={result['batch_id']}）导入完成")
    print(f"  告警 {result['alert_count']} 条，实例 {result['instance_count']} 个")
    print(f"  新建 {result['created']}，已存在（再次出现）{result['already_present']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
