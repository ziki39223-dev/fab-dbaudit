"""数据库合规审计引擎：组合账号权限、健康巡检与备份恢复规则。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..models import Finding
from .models import DbSnapshot
from .rules import (
    audit_backup,
    audit_db_health,
    audit_mysql_accounts,
    audit_mysql_config,
    audit_postgres_accounts,
    audit_postgres_config,
)

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class DbAuditResult:
    generated_at: str
    dialect: str
    hostname: str
    simulated: bool
    accounts_checked: int
    findings: tuple[Finding, ...]
    by_severity: dict[str, int]


def run_db_audit(
    snapshot: DbSnapshot,
    *,
    now: datetime | None = None,
    slow_query_threshold_sec: float = 2.0,
) -> DbAuditResult:
    findings: list[Finding] = []
    if snapshot.dialect == "postgres":
        findings.extend(audit_postgres_accounts(snapshot.accounts, snapshot.pg_hba_rules))
        findings.extend(audit_postgres_config(snapshot.config))
    else:
        findings.extend(audit_mysql_accounts(snapshot.accounts))
        findings.extend(audit_mysql_config(snapshot.config))
    findings.extend(audit_db_health(snapshot.health, slow_query_threshold_sec=slow_query_threshold_sec))
    findings.extend(audit_backup(snapshot, now=now))

    by_severity = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        by_severity[finding.severity.value] += 1

    reference = now or datetime.now(timezone.utc)
    return DbAuditResult(
        generated_at=reference.isoformat(timespec="seconds"),
        dialect=snapshot.dialect,
        hostname=snapshot.hostname,
        simulated=snapshot.simulated,
        accounts_checked=len(snapshot.accounts),
        findings=tuple(findings),
        by_severity=by_severity,
    )


def result_to_dict(result: DbAuditResult) -> dict[str, Any]:
    return {
        "generated_at": result.generated_at,
        "dialect": result.dialect,
        "hostname": result.hostname,
        "simulated": result.simulated,
        "accounts_checked": result.accounts_checked,
        "total_findings": len(result.findings),
        "by_severity": result.by_severity,
        "findings": [
            {
                "id": item.id,
                "title": item.title,
                "severity": item.severity.value,
                "category": item.category,
                "evidence": item.evidence,
                "remediation": item.remediation,
                "references": list(item.references),
            }
            for item in result.findings
        ],
    }
