"""按 docs/reviews.json 记录人工复核与状态处置。

用法：
    python -m scripts.record_reviews
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnplatform.repository import FindingRepository
from vulnplatform.workflow import WorkflowError, apply_transition


def main() -> int:
    parser = argparse.ArgumentParser(description="记录人工复核结论")
    parser.add_argument("--file", default=str(ROOT / "docs" / "reviews.json"))
    parser.add_argument("--db", default=None)
    args = parser.parse_args()

    decisions = json.loads(Path(args.file).read_text(encoding="utf-8"))
    repository = FindingRepository(args.db)
    applied = 0
    missed = 0
    try:
        for decision in decisions:
            match = None
            for finding in repository.list_findings():
                if (
                    finding["plugin_id"] == decision["plugin_id"]
                    and finding["path"] == decision["path"]
                ):
                    match = finding
                    break
            if match is None:
                print(f"[SKIP] 未找到 {decision['plugin_id']} {decision['path']}")
                missed += 1
                continue

            try:
                apply_transition(
                    repository,
                    match["fingerprint"],
                    decision["status"],
                    operator=decision.get("owner", "self"),
                    reason=decision["reason"],
                    verdict=decision["verdict"],
                )
                applied += 1
                print(f"[REVIEW] {decision['plugin_id']} {decision['path']} -> {decision['verdict']}")
            except WorkflowError as exc:
                print(f"[SKIP] {decision['plugin_id']} {decision['path']}：{exc}")
                missed += 1
    finally:
        repository.close()

    print(f"完成：记录 {applied} 条，跳过 {missed} 条")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
