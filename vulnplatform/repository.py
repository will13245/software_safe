"""漏洞仓储：批次导入、稳定指纹去重、状态与复核维护。"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from vulnplatform.db import connect, init_schema
from vulnplatform.fingerprint import fingerprint_from_instance, normalize_url
from vulnplatform.parser import ParsedReport

EDITABLE_FIELDS = {
    "status",
    "owner",
    "fix_branch",
    "fix_commit",
    "disposition",
    "verified_batch_id",
    "risk",
    "risk_code",
}


def file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FindingRepository:
    def __init__(self, db_path: Path | str | None = None) -> None:
        self.connection = connect(db_path)
        init_schema(self.connection)

    def close(self) -> None:
        self.connection.close()

    # ------------------------------------------------------------ 批次

    def create_batch(
        self,
        name: str,
        role: str = "before",
        target: str = "",
        scanner_version: str = "",
        report_sha256: str = "",
        alert_count: int = 0,
        instance_count: int = 0,
    ) -> int:
        try:
            cursor = self.connection.execute(
                "INSERT INTO batches "
                "(name, role, target, scanner_version, report_sha256, alert_count, instance_count, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, role, target, scanner_version, report_sha256, alert_count, instance_count, _now()),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"批次名已存在：{name}") from exc
        return int(cursor.lastrowid)

    def list_batches(self) -> list[dict]:
        rows = self.connection.execute(
            "SELECT * FROM batches ORDER BY id"
        ).fetchall()
        return [dict(row) for row in rows]

    def get_batch(self, batch_id: int) -> dict | None:
        row = self.connection.execute(
            "SELECT * FROM batches WHERE id = ?", (batch_id,)
        ).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------ 导入

    def import_report(
        self,
        report: ParsedReport,
        batch_name: str,
        role: str = "before",
        target: str = "",
        report_sha256: str = "",
    ) -> dict:
        """导入一份报告；按稳定指纹去重，重复导入不新建漏洞。"""
        batch_id = self.create_batch(
            name=batch_name,
            role=role,
            target=target or (report.sites[0] if report.sites else ""),
            scanner_version=report.scanner_version,
            report_sha256=report_sha256,
            alert_count=report.alert_count,
            instance_count=report.instance_count,
        )

        created = 0
        seen = 0
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            for alert in report.alerts:
                for instance in alert.instances:
                    if not instance.uri:
                        continue
                    fingerprint = fingerprint_from_instance(alert.plugin_id, {
                        "method": instance.method,
                        "uri": instance.uri,
                        "param": instance.param,
                    })
                    normalized = normalize_url(instance.uri)

                    existing = self.connection.execute(
                        "SELECT id FROM findings WHERE fingerprint = ?", (fingerprint,)
                    ).fetchone()

                    if existing is None:
                        cursor = self.connection.execute(
                            "INSERT INTO findings "
                            "(fingerprint, plugin_id, name, risk, risk_code, confidence, cwe_id, "
                            " description, solution, method, origin, path, param, status, "
                            " first_batch_id, last_batch_id, first_seen, last_seen) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?)",
                            (
                                fingerprint,
                                alert.plugin_id,
                                alert.name,
                                alert.risk,
                                alert.risk_code,
                                alert.confidence,
                                alert.cwe_id,
                                alert.description,
                                alert.solution,
                                instance.method,
                                normalized.origin,
                                normalized.path,
                                instance.param or normalized.param,
                                batch_id,
                                batch_id,
                                _now(),
                                _now(),
                            ),
                        )
                        finding_id = int(cursor.lastrowid)
                        created += 1
                    else:
                        finding_id = int(existing["id"])
                        self.connection.execute(
                            "UPDATE findings SET last_batch_id = ?, last_seen = ?, "
                            "risk = ?, risk_code = ? WHERE id = ?",
                            (batch_id, _now(), alert.risk, alert.risk_code, finding_id),
                        )
                        seen += 1

                    self.connection.execute(
                        "INSERT OR IGNORE INTO appearances "
                        "(finding_id, batch_id, uri, evidence, risk, risk_code) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            finding_id,
                            batch_id,
                            instance.uri,
                            instance.evidence,
                            alert.risk,
                            alert.risk_code,
                        ),
                    )
            self.connection.execute("COMMIT")
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

        return {
            "batch_id": batch_id,
            "batch_name": batch_name,
            "created": created,
            "already_present": seen,
            "alert_count": report.alert_count,
            "instance_count": report.instance_count,
        }

    # ------------------------------------------------------------ 查询

    def list_findings(
        self,
        status: str | None = None,
        risk: str | None = None,
        owner: str | None = None,
        keyword: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if risk:
            clauses.append("risk = ?")
            params.append(risk)
        if owner:
            clauses.append("owner = ?")
            params.append(owner)
        if keyword:
            clauses.append("(name LIKE ? OR origin LIKE ? OR path LIKE ?)")
            like = f"%{keyword}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.connection.execute(
            f"SELECT * FROM findings {where} ORDER BY "
            "CASE risk_code WHEN '3' THEN 0 WHEN '2' THEN 1 WHEN '1' THEN 2 ELSE 3 END, id",
            params,
        ).fetchall()
        return [dict(row) for row in rows]

    def get_finding(self, fingerprint: str) -> dict | None:
        row = self.connection.execute(
            "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        return dict(row) if row else None

    def update_finding(self, fingerprint: str, **fields) -> None:
        unknown = set(fields) - EDITABLE_FIELDS
        if unknown:
            raise ValueError(f"不允许修改的字段：{sorted(unknown)}")
        if not fields:
            return
        assignments = ", ".join(f"{name} = ?" for name in fields)
        self.connection.execute(
            f"UPDATE findings SET {assignments} WHERE fingerprint = ?",
            [*fields.values(), fingerprint],
        )

    def add_review(
        self,
        fingerprint: str,
        verdict: str,
        reviewer: str = "",
        reason: str = "",
    ) -> None:
        finding = self.get_finding(fingerprint)
        if finding is None:
            raise ValueError(f"漏洞不存在：{fingerprint}")
        self.connection.execute(
            "INSERT INTO reviews (finding_id, verdict, reviewer, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (finding["id"], verdict, reviewer, reason, _now()),
        )

    def list_reviews(self, fingerprint: str) -> list[dict]:
        finding = self.get_finding(fingerprint)
        if finding is None:
            return []
        rows = self.connection.execute(
            "SELECT * FROM reviews WHERE finding_id = ? ORDER BY id", (finding["id"],)
        ).fetchall()
        return [dict(row) for row in rows]

    def review_count(self) -> int:
        row = self.connection.execute("SELECT COUNT(*) AS n FROM reviews").fetchone()
        return int(row["n"])

    # ------------------------------------------------------------ 批次内成员

    def findings_in_batch(self, batch_id: int) -> dict[str, dict]:
        rows = self.connection.execute(
            "SELECT f.fingerprint, f.name, f.plugin_id, "
            "       COALESCE(a.risk, f.risk) AS risk, "
            "       COALESCE(a.risk_code, f.risk_code) AS risk_code, "
            "       f.origin, f.path, f.param, a.uri "
            "FROM appearances a JOIN findings f ON f.id = a.finding_id "
            "WHERE a.batch_id = ?",
            (batch_id,),
        ).fetchall()
        return {row["fingerprint"]: dict(row) for row in rows}

    def batches_of(self, fingerprint: str) -> list[int]:
        finding = self.get_finding(fingerprint)
        if finding is None:
            return []
        rows = self.connection.execute(
            "SELECT batch_id FROM appearances WHERE finding_id = ? ORDER BY batch_id",
            (finding["id"],),
        ).fetchall()
        return [int(row["batch_id"]) for row in rows]

    # ------------------------------------------------------------ 统计

    def stats(self) -> dict:
        risk_rows = self.connection.execute(
            "SELECT risk, COUNT(*) AS n FROM findings GROUP BY risk"
        ).fetchall()
        status_rows = self.connection.execute(
            "SELECT status, COUNT(*) AS n FROM findings GROUP BY status"
        ).fetchall()
        total = self.connection.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        return {
            "total": int(total),
            "by_risk": {row["risk"]: int(row["n"]) for row in risk_rows},
            "by_status": {row["status"]: int(row["n"]) for row in status_rows},
            "reviews": self.review_count(),
        }
