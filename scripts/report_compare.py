"""输出 before/after 对比结果（命令行 + JSON 留证）。

用法：
    python -m scripts.report_compare --before 1 --after 2
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.diff import compare_batches
from vulnplatform.repository import FindingRepository


def main() -> int:
    parser = argparse.ArgumentParser(description="对比两个扫描批次")
    parser.add_argument("--before", type=int, required=True)
    parser.add_argument("--after", type=int, required=True)
    parser.add_argument("--db", default=None)
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "compare.json"))
    args = parser.parse_args()

    repository = FindingRepository(args.db)
    try:
        result = compare_batches(repository, args.before, args.after)
        stats = repository.stats()
    finally:
        repository.close()

    payload = {"compare": result, "stats": stats}
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = result["summary"]
    print(f"对比批次 {args.before} -> {args.after}")
    print(f"  新增 {summary['new']}｜已关闭 {summary['closed']}｜未变 {summary['unchanged']}｜风险变化 {summary['risk_changed']}")
    print(f"  批次内数量：before {summary['before_total']}，after {summary['after_total']}")
    for item in result["closed"]:
        print(f"  [CLOSED] {item['name']} ({item['risk']})")
    for item in result["new"]:
        print(f"  [NEW] {item['name']} ({item['risk']})")
    print(f"已保存：{out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
