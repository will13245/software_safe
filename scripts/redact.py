"""报告脱敏：提交前替换 Cookie、Token、会话标识等敏感片段。

用法：
    python -m scripts.redact
输出：reports/redacted/zap-*.redacted.json/html 与脱敏统计
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RAW_DIR = ROOT / "reports" / "raw"
OUT_DIR = ROOT / "reports" / "redacted"

PATTERNS: list[tuple[str, str]] = [
    (r"(sid=)[^;\"'\s&]+", r"\1<REDACTED>"),
    (r"(JSESSIONID=)[^;\"'\s&]+", r"\1<REDACTED>"),
    (r"(?i)(apikey=)[^&\"'\s]+", r"\1<REDACTED>"),
    (r"(?i)(api[_-]?key\")?(\s*:\s*\")[A-Za-z0-9_\-]{16,}\"", r"\2<REDACTED>\""),
    (r"(?i)(token=)[^&\"'\s]+", r"\1<REDACTED>"),
    (r"(?i)(authorization:\s*)[^\r\n\"<]+", r"\1<REDACTED>"),
    (r"(?i)(cookie:\s*)[^\r\n\"<]+", r"\1<REDACTED>"),
]


def redact_text(text: str) -> tuple[str, int]:
    total = 0
    for pattern, replacement in PATTERNS:
        text, count = re.subn(pattern, replacement, text)
        total += count
    return text, total


def main() -> int:
    if not RAW_DIR.exists():
        print("没有原始报告，请先运行扫描。")
        return 1
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary = []

    for source in sorted(RAW_DIR.glob("zap-*")):
        if source.suffix not in {".json", ".html"}:
            continue
        text = source.read_text(encoding="utf-8", errors="ignore")
        redacted, count = redact_text(text)
        target = OUT_DIR / f"{source.stem}.redacted{source.suffix}"
        if source.suffix == ".json":
            try:
                target.write_text(
                    json.dumps(json.loads(redacted), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except json.JSONDecodeError:
                target.write_text(redacted, encoding="utf-8")
        else:
            target.write_text(redacted, encoding="utf-8")
        summary.append({"file": source.name, "replacements": count, "output": target.name})
        print(f"[REDACT] {source.name} -> {target.name}（替换 {count} 处）")

    report = OUT_DIR / "redaction-summary.json"
    report.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已保存：{report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
