"""漏洞工作流测试（对应 PDF：≥6 项；状态、负责人、处置与"只有有证据才可 Verified"）。"""

from __future__ import annotations

import pytest

from vulnplatform.parser import parse_report
from vulnplatform.workflow import (
    WorkflowError,
    apply_transition,
    can_transition,
    closure_ready,
)


def _report(plugin: str, uri: str = "http://127.0.0.1:8002/") -> dict:
    return {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": plugin,
                        "name": f"alert-{plugin}",
                        "riskcode": "2",
                        "instances": [{"uri": uri, "method": "GET"}],
                    }
                ]
            }
        ]
    }


def _setup(repo, *, after_contains: bool) -> str:
    repo.import_report(parse_report(_report("10020")), batch_name="before", role="before")
    after_payload = _report("10020") if after_contains else _report("10021")
    repo.import_report(parse_report(after_payload), batch_name="after", role="after")
    for finding in repo.list_findings():
        if finding["plugin_id"] == "10020":
            return finding["fingerprint"]
    raise AssertionError("未找到 10020 漏洞")


def _walk_to_resolved(repo, fingerprint: str) -> None:
    for target in ("Confirmed", "In Progress", "Resolved"):
        apply_transition(repo, fingerprint, target, reason="流程推进")


def test_allowed_transition_from_new_to_confirmed(repo):
    fingerprint = _setup(repo, after_contains=False)

    updated = apply_transition(repo, fingerprint, "Confirmed", reason="人工确认真阳性")

    assert updated["status"] == "Confirmed"
    assert updated["disposition"] == "人工确认真阳性"


def test_illegal_transition_from_new_to_resolved(repo):
    fingerprint = _setup(repo, after_contains=False)

    allowed, message = can_transition("New", "Resolved")
    assert allowed is False
    assert "不允许" in message

    with pytest.raises(WorkflowError):
        apply_transition(repo, fingerprint, "Resolved")


def test_new_cannot_jump_to_verified(repo):
    fingerprint = _setup(repo, after_contains=False)

    with pytest.raises(WorkflowError):
        apply_transition(repo, fingerprint, "Verified", after_batch_id=2)


def test_verified_requires_fix_commit(repo):
    fingerprint = _setup(repo, after_contains=False)
    _walk_to_resolved(repo, fingerprint)

    ready, detail = closure_ready(repo, fingerprint, 2)
    assert ready is False
    assert "Commit" in detail

    with pytest.raises(WorkflowError, match="缺少修复 Commit"):
        apply_transition(repo, fingerprint, "Verified", after_batch_id=2)


def test_verified_rejected_when_still_present_after_rescan(repo):
    fingerprint = _setup(repo, after_contains=True)
    repo.update_finding(fingerprint, fix_commit="abc1234")
    _walk_to_resolved(repo, fingerprint)

    ready, detail = closure_ready(repo, fingerprint, 2)
    assert ready is False
    assert "仍然出现" in detail

    with pytest.raises(WorkflowError, match="仍然出现"):
        apply_transition(repo, fingerprint, "Verified", after_batch_id=2)


def test_verified_succeeds_with_commit_and_clean_rescan(repo):
    fingerprint = _setup(repo, after_contains=False)
    repo.update_finding(fingerprint, fix_commit="abc1234", fix_branch="fix/10020")
    _walk_to_resolved(repo, fingerprint)

    updated = apply_transition(
        repo, fingerprint, "Verified", operator="self", reason="复扫不再出现", after_batch_id=2
    )

    assert updated["status"] == "Verified"
    assert updated["verified_batch_id"] == 2


def test_verified_is_terminal(repo):
    allowed, _ = can_transition("Verified", "Confirmed")
    assert allowed is False


def test_transition_with_reason_creates_review_record(repo):
    fingerprint = _setup(repo, after_contains=False)

    apply_transition(repo, fingerprint, "Confirmed", operator="self", reason="证据可复现")

    reviews = repo.list_reviews(fingerprint)
    assert reviews
    assert "Confirmed" in reviews[-1]["reason"]
    assert reviews[-1]["reviewer"] == "self"


def test_owner_and_disposition_are_editable(repo):
    fingerprint = _setup(repo, after_contains=False)

    repo.update_finding(fingerprint, owner="alice", disposition="待排期")

    finding = repo.get_finding(fingerprint)
    assert finding["owner"] == "alice"
    assert finding["disposition"] == "待排期"


def test_unknown_field_is_rejected(repo):
    fingerprint = _setup(repo, after_contains=False)

    with pytest.raises(ValueError):
        repo.update_finding(fingerprint, unexpected="x")
