"""复扫比较：按稳定指纹对比两个批次，输出新增 / 未变 / 已关闭 / 风险变化。"""

from __future__ import annotations


def compare_batches(repository, before_batch_id: int, after_batch_id: int) -> dict:
    before = repository.findings_in_batch(before_batch_id)
    after = repository.findings_in_batch(after_batch_id)

    before_ids = set(before)
    after_ids = set(after)

    new_ids = sorted(after_ids - before_ids)
    closed_ids = sorted(before_ids - after_ids)
    common_ids = sorted(before_ids & after_ids)

    risk_changed = []
    unchanged = []
    for fingerprint in common_ids:
        before_risk = before[fingerprint]["risk"]
        after_risk = after[fingerprint]["risk"]
        if before_risk != after_risk:
            risk_changed.append(
                {
                    "fingerprint": fingerprint,
                    "name": after[fingerprint]["name"],
                    "before_risk": before_risk,
                    "after_risk": after_risk,
                }
            )
        else:
            unchanged.append(
                {
                    "fingerprint": fingerprint,
                    "name": after[fingerprint]["name"],
                    "risk": after_risk,
                }
            )

    return {
        "before_batch_id": before_batch_id,
        "after_batch_id": after_batch_id,
        "new": [{"fingerprint": fid, "name": after[fid]["name"], "risk": after[fid]["risk"]} for fid in new_ids],
        "closed": [{"fingerprint": fid, "name": before[fid]["name"], "risk": before[fid]["risk"]} for fid in closed_ids],
        "unchanged": unchanged,
        "risk_changed": risk_changed,
        "summary": {
            "new": len(new_ids),
            "closed": len(closed_ids),
            "unchanged": len(unchanged),
            "risk_changed": len(risk_changed),
            "before_total": len(before_ids),
            "after_total": len(after_ids),
        },
    }
