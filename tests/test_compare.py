"""复扫比较测试（对应 PDF：≥2 项；新增/未变/关闭分类可核对）。"""

from __future__ import annotations

from vulnplatform.diff import compare_batches
from vulnplatform.parser import parse_report


def _report(items: list[tuple[str, str, str]]) -> dict:
    """items: (pluginid, uri, riskcode)"""
    alerts = []
    for plugin, uri, risk in items:
        alerts.append(
            {
                "pluginid": plugin,
                "name": f"alert-{plugin}",
                "riskcode": risk,
                "instances": [{"uri": uri, "method": "GET"}],
            }
        )
    return {"site": [{"alerts": alerts}]}


def test_compare_classifies_closed_and_unchanged(repo):
    repo.import_report(
        parse_report(
            _report(
                [
                    ("10020", "http://127.0.0.1:8002/", "2"),
                    ("10021", "http://127.0.0.1:8002/", "1"),
                ]
            )
        ),
        batch_name="before",
        role="before",
    )
    repo.import_report(
        parse_report(_report([("10021", "http://127.0.0.1:8002/", "1")])),
        batch_name="after",
        role="after",
    )

    result = compare_batches(repo, before_batch_id=1, after_batch_id=2)

    assert result["summary"]["closed"] == 1
    assert result["summary"]["unchanged"] == 1
    assert result["summary"]["new"] == 0
    assert result["closed"][0]["name"] == "alert-10020"


def test_compare_detects_new_and_risk_change(repo):
    repo.import_report(
        parse_report(_report([("10021", "http://127.0.0.1:8002/", "1")])),
        batch_name="before",
        role="before",
    )
    repo.import_report(
        parse_report(
            _report(
                [
                    ("10021", "http://127.0.0.1:8002/", "2"),
                    ("10038", "http://127.0.0.1:8002/login", "2"),
                ]
            )
        ),
        batch_name="after",
        role="after",
    )

    result = compare_batches(repo, before_batch_id=1, after_batch_id=2)

    assert result["summary"]["new"] == 1
    assert result["summary"]["risk_changed"] == 1
    assert result["risk_changed"][0]["before_risk"] == "Low"
    assert result["risk_changed"][0]["after_risk"] == "Medium"
    assert result["new"][0]["name"] == "alert-10038"
