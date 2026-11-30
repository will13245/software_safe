"""稳定指纹与跨批次去重测试（对应 PDF：解析/去重 ≥8 项，本文件覆盖去重部分）。"""

from __future__ import annotations

from vulnplatform.fingerprint import normalize_url, stable_fingerprint
from vulnplatform.parser import parse_report


def _report(uri: str, method: str = "GET", param: str = "", plugin: str = "10020") -> dict:
    return {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": plugin,
                        "name": "Missing Anti-clickjacking Header",
                        "riskcode": "2",
                        "instances": [{"uri": uri, "method": method, "param": param}],
                    }
                ]
            }
        ]
    }


def test_reimport_does_not_create_duplicates(repo, sample_report):
    report = parse_report(sample_report)

    first = repo.import_report(report, batch_name="b1")
    second = repo.import_report(report, batch_name="b2")

    assert first["created"] == 3
    assert second["created"] == 0
    assert second["already_present"] == 3
    assert len(repo.list_findings()) == 3


def test_query_values_do_not_change_fingerprint():
    left = stable_fingerprint("10020", "GET", "http://127.0.0.1:8002/search?q=abc")
    right = stable_fingerprint("10020", "GET", "http://127.0.0.1:8002/search?q=xyz")

    assert left == right


def test_different_param_name_changes_fingerprint():
    left = stable_fingerprint("10020", "GET", "http://127.0.0.1:8002/search?q=abc")
    right = stable_fingerprint("10020", "GET", "http://127.0.0.1:8002/search?page=2")

    assert left != right


def test_different_method_changes_fingerprint():
    left = stable_fingerprint("10020", "GET", "http://127.0.0.1:8002/api/items")
    right = stable_fingerprint("10020", "POST", "http://127.0.0.1:8002/api/items")

    assert left != right


def test_normalize_url_drops_query_and_trailing_slash():
    target = normalize_url("http://127.0.0.1:8002/api/items/?token=secret#frag")

    assert target.origin == "http://127.0.0.1:8002"
    assert target.path == "/api/items"
    assert "secret" not in target.origin + target.path


def test_appearance_history_keeps_each_batch(repo):
    repo.import_report(parse_report(_report("http://127.0.0.1:8002/")), batch_name="b1")
    repo.import_report(parse_report(_report("http://127.0.0.1:8002/")), batch_name="b2")

    finding = repo.list_findings()[0]

    assert repo.batches_of(finding["fingerprint"]) == [1, 2]


def test_same_path_different_plugin_is_separate_finding(repo):
    repo.import_report(
        parse_report(_report("http://127.0.0.1:8002/", plugin="10020")), batch_name="p1"
    )
    repo.import_report(
        parse_report(_report("http://127.0.0.1:8002/", plugin="10021")), batch_name="p2"
    )

    assert len(repo.list_findings()) == 2


def test_import_records_report_metadata(repo, sample_report):
    result = repo.import_report(
        parse_report(sample_report),
        batch_name="meta",
        role="before",
        report_sha256="a" * 64,
    )

    batch = repo.get_batch(result["batch_id"])
    assert batch["role"] == "before"
    assert batch["report_sha256"] == "a" * 64
    assert batch["alert_count"] == 2
