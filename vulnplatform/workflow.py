"""状态机：漏洞生命周期与"Verified 必须有证据"的强约束。"""

from __future__ import annotations

STATUSES = [
    "New",
    "Confirmed",
    "False Positive",
    "Accepted Risk",
    "In Progress",
    "Resolved",
    "Verified",
]

# 允许的状态迁移；Verified 为终态
TRANSITIONS: dict[str, set[str]] = {
    "New": {"Confirmed", "False Positive", "Accepted Risk", "In Progress"},
    "Confirmed": {"In Progress", "False Positive", "Accepted Risk", "Resolved"},
    "In Progress": {"Resolved", "Accepted Risk", "Confirmed"},
    "Resolved": {"Verified", "In Progress", "Accepted Risk"},
    "False Positive": {"New", "Confirmed"},
    "Accepted Risk": {"Confirmed", "In Progress"},
    "Verified": set(),
}

REVIEW_VERDICTS = ["True Positive", "False Positive", "Accepted Risk"]


class WorkflowError(Exception):
    """不允许的状态迁移或证据不足。"""


def can_transition(current: str, target: str) -> tuple[bool, str]:
    if current not in TRANSITIONS:
        return False, f"未知的当前状态：{current}"
    if target not in STATUSES:
        return False, f"未知的目标状态：{target}"
    if current == target:
        return False, "状态未变化"
    if target not in TRANSITIONS[current]:
        return False, f"不允许从 {current} 迁移到 {target}"
    return True, "ok"


def closure_ready(repository, fingerprint: str, after_batch_id: int | None) -> tuple[bool, str]:
    """判断是否具备标记 Verified 的证据。"""
    finding = repository.get_finding(fingerprint)
    if finding is None:
        return False, "漏洞不存在"
    if not finding.get("fix_commit"):
        return False, "缺少修复 Commit"
    if not after_batch_id:
        return False, "缺少复扫批次"

    after = repository.findings_in_batch(after_batch_id)
    if fingerprint in after:
        return False, "复扫批次中仍然出现，不能标记 Verified"

    batches = repository.batches_of(fingerprint)
    before_like = [batch for batch in batches if batch < after_batch_id]
    if not before_like:
        return False, "该漏洞未在修复前的批次中出现，无法证明修复"
    return True, "已具备复扫证据"


def apply_transition(
    repository,
    fingerprint: str,
    target: str,
    operator: str = "",
    reason: str = "",
    after_batch_id: int | None = None,
    verdict: str = "状态变更",
) -> dict:
    finding = repository.get_finding(fingerprint)
    if finding is None:
        raise WorkflowError(f"漏洞不存在：{fingerprint}")

    allowed, message = can_transition(finding["status"], target)
    if not allowed:
        raise WorkflowError(message)

    updates: dict[str, object] = {"status": target}
    if target == "Verified":
        ready, detail = closure_ready(repository, fingerprint, after_batch_id)
        if not ready:
            raise WorkflowError(f"证据不足，不能 Verified：{detail}")
        updates["verified_batch_id"] = after_batch_id
    if reason:
        updates["disposition"] = reason

    repository.update_finding(fingerprint, **updates)
    if reason:
        repository.add_review(
            fingerprint,
            verdict=verdict,
            reviewer=operator,
            reason=f"{finding['status']} -> {target}：{reason}",
        )
    return repository.get_finding(fingerprint) or {}
