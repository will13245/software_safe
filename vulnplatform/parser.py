"""解析 ZAP Traditional JSON 报告。

2.17.0 结构：`site[] -> alerts[] -> instances[]`。
注意：不能假设每条 alert 顶层都有 url，位置信息在 instances 的 uri 里；
描述与建议字段含 HTML，入库前统一转纯文本，避免把扫描证据当可信 HTML 执行。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path

RISK_LABELS = {
    "0": "Informational",
    "1": "Low",
    "2": "Medium",
    "3": "High",
}

CONFIDENCE_LABELS = {
    "0": "False Positive",
    "1": "Low",
    "2": "Medium",
    "3": "High",
    "4": "Confirmed",
}

TAG_RE = re.compile(r"<[^>]+>")


class ReportFormatError(Exception):
    """报告不是可解析的 ZAP Traditional JSON。"""


def strip_html(text: str | None) -> str:
    if not text:
        return ""
    without_tags = TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", unescape(without_tags)).strip()


@dataclass
class ParsedInstance:
    uri: str
    method: str = "GET"
    param: str = ""
    evidence: str = ""
    attack: str = ""
    other_info: str = ""


@dataclass
class ParsedAlert:
    plugin_id: str
    name: str
    risk_code: str
    risk: str
    confidence: str
    cwe_id: str
    description: str
    solution: str
    reference: str
    instances: list[ParsedInstance] = field(default_factory=list)

    @property
    def is_informational(self) -> bool:
        return self.risk_code == "0"


@dataclass
class ParsedReport:
    scanner_version: str
    sites: list[str]
    alerts: list[ParsedAlert]
    skipped_alerts: int = 0

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @property
    def instance_count(self) -> int:
        return sum(len(alert.instances) for alert in self.alerts)


def _parse_instance(raw: dict) -> ParsedInstance:
    return ParsedInstance(
        uri=str(raw.get("uri") or raw.get("url") or ""),
        method=str(raw.get("method") or "GET").upper(),
        param=str(raw.get("param") or ""),
        evidence=strip_html(str(raw.get("evidence") or ""))[:500],
        attack=strip_html(str(raw.get("attack") or ""))[:300],
        other_info=strip_html(str(raw.get("otherinfo") or ""))[:300],
    )


def parse_report(data: dict, *, strict: bool = True) -> ParsedReport:
    if not isinstance(data, dict):
        raise ReportFormatError("报告根节点必须是 JSON 对象")
    if "site" not in data:
        raise ReportFormatError("缺少 site 字段，可能不是 ZAP Traditional JSON 报告")

    sites_raw = data.get("site") or []
    if not isinstance(sites_raw, list):
        raise ReportFormatError("site 字段必须是数组")

    alerts: list[ParsedAlert] = []
    site_names: list[str] = []
    skipped = 0

    for site in sites_raw:
        if not isinstance(site, dict):
            continue
        site_names.append(str(site.get("@name") or site.get("@host") or ""))
        for alert_raw in site.get("alerts") or []:
            if not isinstance(alert_raw, dict):
                skipped += 1
                continue
            plugin_id = str(alert_raw.get("pluginid") or alert_raw.get("alertRef") or "").strip()
            name = str(alert_raw.get("name") or alert_raw.get("alert") or "").strip()
            if not plugin_id or not name:
                if strict:
                    raise ReportFormatError("告警缺少 pluginid 或 name")
                skipped += 1
                continue

            risk_code = str(alert_raw.get("riskcode") or "0")
            instances_raw = alert_raw.get("instances") or []
            instances = [
                _parse_instance(item) for item in instances_raw if isinstance(item, dict)
            ]

            if not instances:
                # 兼容：个别导出在 alert 层带 uri
                fallback_uri = str(alert_raw.get("url") or alert_raw.get("uri") or "")
                if fallback_uri:
                    instances = [ParsedInstance(uri=fallback_uri)]
                else:
                    skipped += 1
                    continue

            alerts.append(
                ParsedAlert(
                    plugin_id=plugin_id,
                    name=name,
                    risk_code=risk_code,
                    risk=RISK_LABELS.get(risk_code, "Informational"),
                    confidence=CONFIDENCE_LABELS.get(
                        str(alert_raw.get("confidence") or ""), "Medium"
                    ),
                    cwe_id=str(alert_raw.get("cweid") or ""),
                    description=strip_html(str(alert_raw.get("desc") or ""))[:2000],
                    solution=strip_html(str(alert_raw.get("solution") or ""))[:2000],
                    reference=strip_html(str(alert_raw.get("reference") or ""))[:1000],
                    instances=instances,
                )
            )

    return ParsedReport(
        scanner_version=str(data.get("@version") or "unknown"),
        sites=site_names,
        alerts=alerts,
        skipped_alerts=skipped,
    )


def load_report(path: Path, *, strict: bool = True) -> ParsedReport:
    path = Path(path)
    if not path.exists():
        raise ReportFormatError(f"报告文件不存在：{path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReportFormatError(f"报告不是合法 JSON：{exc}") from exc
    return parse_report(data, strict=strict)
