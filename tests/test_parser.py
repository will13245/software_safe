"""解析测试（对应 PDF：解析/去重 ≥8 项，本文件覆盖解析部分）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnplatform.parser import ReportFormatError, load_report, parse_report


def test_parses_alerts_and_instances(sample_report):
    report = parse_report(sample_report)

    assert report.alert_count == 2
    assert report.instance_count == 3
    assert report.sites == ["http://127.0.0.1:8002"]
    first = report.alerts[0]
    assert first.plugin_id == "10020"
    assert first.risk == "Medium"
    assert first.cwe_id == "1021"


def test_html_is_stripped_from_text_fields(sample_report):
    report = parse_report(sample_report)

    alert = report.alerts[0]
    assert "<p>" not in alert.description
    assert "<b>" not in alert.description
    assert "X-Frame-Options" in alert.description


def test_risk_labels_are_mapped(sample_report):
    report = parse_report(sample_report)

    assert report.alerts[0].risk == "Medium"
    assert report.alerts[1].risk == "Low"


def test_missing_site_field_is_rejected():
    with pytest.raises(ReportFormatError, match="site"):
        parse_report({"@version": "2.17.0"})


def test_non_object_root_is_rejected():
    with pytest.raises(ReportFormatError):
        parse_report([])  # type: ignore[arg-type]


def test_alert_without_plugin_id_fails_in_strict_mode():
    broken = {
        "site": [{"alerts": [{"name": "无名告警", "instances": [{"uri": "http://127.0.0.1:8002/"}]}]}]
    }
    with pytest.raises(ReportFormatError, match="pluginid"):
        parse_report(broken, strict=True)

    lenient = parse_report(broken, strict=False)
    assert lenient.alert_count == 0
    assert lenient.skipped_alerts == 1


def test_alert_with_url_but_no_instances_is_recovered():
    payload = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10038",
                        "name": "CSP Missing",
                        "riskcode": "2",
                        "uri": "http://127.0.0.1:8002/",
                    }
                ]
            }
        ]
    }
    report = parse_report(payload)

    assert report.alert_count == 1
    assert report.alerts[0].instances[0].uri == "http://127.0.0.1:8002/"


def test_invalid_json_file_is_rejected(tmp_path: Path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(ReportFormatError, match="JSON"):
        load_report(path)


def test_missing_file_is_rejected(tmp_path: Path):
    with pytest.raises(ReportFormatError, match="不存在"):
        load_report(tmp_path / "nope.json")


def test_load_report_from_disk(tmp_path: Path, sample_report):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(sample_report), encoding="utf-8")

    report = load_report(path)

    assert report.alert_count == 2
