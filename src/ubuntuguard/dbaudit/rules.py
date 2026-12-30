"""数据库账号权限、健康巡检与备份恢复合规规则（纯函数，便于单测）。"""

from __future__ import annotations

from datetime import datetime, timezone

from ..models import Finding, Severity
from .models import DbAccount, DbConfig, DbHealth, DbSnapshot

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
HIGH_RISK_MYSQL_PRIVS = {
    "ALL PRIVILEGES",
    "ALL",
    "SUPER",
    "GRANT OPTION",
    "CREATE USER",
    "FILE",
    "SHUTDOWN",
    "PROCESS",
    "REPLICATION SLAVE",
    "REPLICATION CLIENT",
}

REF_MYSQL = ("CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限", "等保 2.0 8.1.4.2 访问控制")
REF_PG = ("CIS PostgreSQL Benchmark 角色与认证", "等保 2.0 8.1.4.1 身份鉴别")

WILDCARD_BIND_ADDRESSES = {"0.0.0.0", "::", "*", "[::]", "0.0.0.0/0"}


def audit_mysql_config(config: DbConfig) -> list[Finding]:
    """MySQL 安全配置规则（字段未采集时跳过）。"""
    findings: list[Finding] = []
    bind = (config.bind_address or "").strip().lower()
    if bind and bind in WILDCARD_BIND_ADDRESSES:
        findings.append(
            Finding(
                id="DB-MYSQL-BIND-WILDCARD",
                title=f"MySQL 监听地址为通配地址：{config.bind_address}",
                severity=Severity.HIGH,
                category="database-config",
                evidence={"bind_address": config.bind_address},
                remediation="在 my.cnf 设置 bind-address 为业务网段/回环地址（如 10.10.0.5），并用防火墙限制 3306 来源。",
                references=("CIS MySQL 8.0 Benchmark 2.x 网络配置", "等保 2.0 8.1.4.2 访问控制"),
            )
        )
    if config.local_infile is True:
        findings.append(
            Finding(
                id="DB-MYSQL-LOCAL-INFILE",
                title="MySQL 启用了 local_infile",
                severity=Severity.MEDIUM,
                category="database-config",
                evidence={"local_infile": True},
                remediation="设置 local_infile=OFF；确需导入时在受控窗口临时开启，并避免授予业务账号 FILE 权限。",
                references=("CIS MySQL 8.0 Benchmark 3.x 安全配置",),
            )
        )
    return findings


def audit_postgres_config(config: DbConfig) -> list[Finding]:
    """PostgreSQL 安全配置规则（字段未采集时跳过）。"""
    findings: list[Finding] = []
    if config.ssl is False:
        findings.append(
            Finding(
                id="DB-PG-SSL-OFF",
                title="PostgreSQL 未启用 SSL/TLS",
                severity=Severity.MEDIUM,
                category="database-config",
                evidence={"ssl": False},
                remediation="在 postgresql.conf 设置 ssl=on 并部署证书，pg_hba.conf 远程连接使用 hostssl + scram-sha-256。",
                references=("CIS PostgreSQL Benchmark 传输加密", "等保 2.0 8.1.4.1 身份鉴别"),
            )
        )
    return findings


def _norm_privs(privileges: tuple[str, ...]) -> set[str]:
    return {p.strip().upper() for p in privileges}


def audit_mysql_accounts(accounts: tuple[DbAccount, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for account in accounts:
        label = f"{account.username}@{account.host}"
        privs = _norm_privs(account.privileges)

        if account.username == "root" and account.host not in LOCAL_HOSTS:
            findings.append(
                Finding(
                    id="DB-MYSQL-ROOT-REMOTE",
                    title=f"MySQL root 允许远程登录：{label}",
                    severity=Severity.HIGH,
                    category="database",
                    evidence={"user": account.username, "host": account.host},
                    remediation="将 root@% 收敛为 root@localhost，远程运维改用普通账号 + 跳板机/SSH 隧道。",
                    references=REF_MYSQL,
                )
            )
        if not account.password_set and not account.locked:
            findings.append(
                Finding(
                    id="DB-MYSQL-EMPTY-PASSWORD",
                    title=f"MySQL 账号未设置密码：{label}",
                    severity=Severity.CRITICAL,
                    category="database",
                    evidence={"user": account.username, "host": account.host, "password_set": False},
                    remediation="立即为账号设置强密码，或锁定/删除无用账号。",
                    references=REF_MYSQL,
                )
            )
        if account.username in {"", "anonymous"}:
            findings.append(
                Finding(
                    id="DB-MYSQL-ANON-ACCOUNT",
                    title="MySQL 存在匿名账号",
                    severity=Severity.HIGH,
                    category="database",
                    evidence={"user": account.username, "host": account.host},
                    remediation="执行 DROP USER ''@host 删除匿名账号。",
                    references=REF_MYSQL,
                )
            )
        if account.grant_option:
            findings.append(
                Finding(
                    id="DB-MYSQL-GRANT-OPTION",
                    title=f"MySQL 账号拥有 GRANT OPTION：{label}",
                    severity=Severity.MEDIUM,
                    category="database",
                    evidence={"user": account.username, "host": account.host},
                    remediation="回收 GRANT OPTION 权限，最小化授权管理面。",
                    references=REF_MYSQL,
                )
            )
        if account.host == "%" and (privs & HIGH_RISK_MYSQL_PRIVS):
            findings.append(
                Finding(
                    id="DB-MYSQL-WILDCARD-PRIVILEGE",
                    title=f"MySQL 账号以通配主机开放高权限：{label}",
                    severity=Severity.HIGH,
                    category="database",
                    evidence={
                        "user": account.username,
                        "host": account.host,
                        "privileges": sorted(privs & HIGH_RISK_MYSQL_PRIVS),
                    },
                    remediation="把 host 收敛到应用网段（如 10.10.%），并按最小权限拆分业务账号。",
                    references=REF_MYSQL,
                )
            )
    return findings


def audit_postgres_accounts(
    accounts: tuple[DbAccount, ...], pg_hba_rules: tuple[str, ...]
) -> list[Finding]:
    findings: list[Finding] = []
    for account in accounts:
        role = account.username
        if account.is_superuser and role != "postgres":
            findings.append(
                Finding(
                    id="DB-PG-SUPERUSER",
                    title=f"PostgreSQL 存在非默认超级用户：{role}",
                    severity=Severity.HIGH,
                    category="database",
                    evidence={"role": role, "is_superuser": True},
                    remediation="撤销 SUPERUSER，保留单一大权限账号并用 RBAC 角色授权。",
                    references=REF_PG,
                )
            )
        if account.can_create_role and not account.is_superuser:
            findings.append(
                Finding(
                    id="DB-PG-CREATE-ROLE",
                    title=f"PostgreSQL 角色可创建角色：{role}",
                    severity=Severity.MEDIUM,
                    category="database",
                    evidence={"role": role, "can_create_role": True},
                    remediation="ALTER ROLE ... NOCREATEROLE，角色管理交由 DBA 集中执行。",
                    references=REF_PG,
                )
            )
        if account.can_create_db and not account.is_superuser:
            findings.append(
                Finding(
                    id="DB-PG-CREATE-DB",
                    title=f"PostgreSQL 角色可创建数据库：{role}",
                    severity=Severity.MEDIUM,
                    category="database",
                    evidence={"role": role, "can_create_db": True},
                    remediation="ALTER ROLE ... NOCREATEDB，建库操作走 DBA 流程。",
                    references=REF_PG,
                )
            )
        if not account.password_set and not account.locked and not account.is_superuser:
            findings.append(
                Finding(
                    id="DB-PG-NO-PASSWORD",
                    title=f"PostgreSQL 登录角色未设置密码：{role}",
                    severity=Severity.HIGH,
                    category="database",
                    evidence={"role": role, "password_set": False},
                    remediation="为角色设置强密码，或撤销 LOGIN/锁定账号。",
                    references=REF_PG,
                )
            )

    for rule in pg_hba_rules:
        parts = rule.split()
        if len(parts) < 5:
            continue
        method = parts[-1].lower()
        if method == "trust":
            database, user = parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else ""
            evidence = {"rule": rule, "database": database, "user": user, "method": "trust"}
            if database == "all" and user == "all":
                findings.append(
                    Finding(
                        id="DB-PG-TRUST-HBA",
                        title="PostgreSQL pg_hba.conf 存在 trust 认证规则",
                        severity=Severity.HIGH,
                        category="database",
                        evidence=evidence,
                        remediation="将 trust 改为 scram-sha-256（本地可保留 peer），并限制来源网段。",
                        references=REF_PG,
                    )
                )
    return findings


def audit_db_health(
    health: DbHealth, *, slow_query_threshold_sec: float = 2.0
) -> list[Finding]:
    findings: list[Finding] = []

    if health.max_connections > 0:
        usage = health.current_connections / health.max_connections
        if usage >= 0.75:
            severity = Severity.HIGH if usage >= 0.9 else Severity.MEDIUM
            findings.append(
                Finding(
                    id="DB-HEALTH-CONNECTIONS-HIGH",
                    title=f"数据库连接数使用率过高：{usage:.0%}",
                    severity=severity,
                    category="database-health",
                    evidence={
                        "current_connections": health.current_connections,
                        "max_connections": health.max_connections,
                        "usage_percent": round(usage * 100, 1),
                        "active_connections": health.active_connections,
                    },
                    remediation="排查连接泄漏（应用连接池空闲回收、sleep 连接清理），必要时调整 max_connections。",
                    references=("等保 2.0 8.1.4.3 安全审计/资源控制",),
                )
            )

    for query in health.slow_queries:
        if query.duration_sec < slow_query_threshold_sec:
            continue
        sql_preview = query.sql if len(query.sql) <= 160 else query.sql[:160] + "..."
        findings.append(
            Finding(
                id="DB-HEALTH-SLOW-QUERY",
                title=f"发现慢查询（耗时 {query.duration_sec:.1f}s）",
                severity=Severity.HIGH if query.duration_sec >= 30 else Severity.MEDIUM,
                category="database-health",
                evidence={
                    "sql": sql_preview,
                    "duration_sec": query.duration_sec,
                    "user": query.user,
                    "db": query.db,
                    "threshold_sec": slow_query_threshold_sec,
                },
                remediation="结合 EXPLAIN 分析执行计划、补充索引或拆分大查询，开启慢查询日志持续跟踪。",
                references=("等保 2.0 8.1.4.3 安全审计",),
            )
        )

    for wait in health.lock_waits:
        findings.append(
            Finding(
                id="DB-HEALTH-LOCK-WAIT",
                title=f"发现锁等待（等待 {wait.wait_sec:.1f}s）",
                severity=Severity.HIGH if wait.wait_sec >= 30 else Severity.MEDIUM,
                category="database-health",
                evidence={
                    "waiting_pid": wait.waiting_pid,
                    "blocking_pid": wait.blocking_pid,
                    "wait_sec": wait.wait_sec,
                    "relation": wait.relation,
                },
                remediation="定位阻塞会话（SHOW PROCESSLIST / pg_stat_activity），确认长事务并评估 kill 或分批提交。",
                references=("等保 2.0 8.1.4.3 安全审计",),
            )
        )

    for tx in health.long_transactions:
        if tx.duration_sec < 10:
            continue
        severity = (
            Severity.HIGH if tx.duration_sec >= 300 else Severity.MEDIUM if tx.duration_sec >= 60 else Severity.LOW
        )
        findings.append(
            Finding(
                id="DB-HEALTH-LONG-TRANSACTION",
                title=f"发现长事务（持续 {tx.duration_sec:.0f}s，PID {tx.pid}）",
                severity=severity,
                category="database-health",
                evidence={
                    "pid": tx.pid,
                    "duration_sec": tx.duration_sec,
                    "user": tx.user,
                    "state": tx.state,
                },
                remediation="拆分大事务、设置语句/事务超时（max_execution_time / idle_in_transaction_session_timeout）。",
                references=("等保 2.0 8.1.4.3 安全审计",),
            )
        )
    return findings


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def audit_backup(snapshot: DbSnapshot, *, now: datetime | None = None) -> list[Finding]:
    findings: list[Finding] = []
    reference = now or datetime.now(timezone.utc)
    if not snapshot.backup.enabled:
        findings.append(
            Finding(
                id="DB-BACKUP-MISSING",
                title="未配置数据库备份策略",
                severity=Severity.HIGH,
                category="backup",
                evidence={"enabled": False, "hostname": snapshot.hostname},
                remediation="配置每日全量/增量备份、异地/异机留存并校验备份文件完整性。",
                references=("等保 2.0 8.1.4.4 数据备份恢复",),
            )
        )
        return findings

    last_backup = _parse_iso(snapshot.backup.last_backup_at)
    if last_backup is None or (reference - last_backup).days > 1:
        findings.append(
            Finding(
                id="DB-BACKUP-STALE",
                title="最近一次数据库备份缺失或超过 1 天",
                severity=Severity.MEDIUM,
                category="backup",
                evidence={
                    "last_backup_at": snapshot.backup.last_backup_at,
                    "schedule": snapshot.backup.schedule,
                },
                remediation="检查备份定时任务与失败告警，确保备份周期满足 RPO 要求。",
                references=("等保 2.0 8.1.4.4 数据备份恢复",),
            )
        )

    last_drill = _parse_iso(snapshot.backup.last_restore_drill_at)
    if last_drill is None or (reference - last_drill).days > 90:
        findings.append(
            Finding(
                id="DB-BACKUP-DRILL-MISSING",
                title="超过 90 天未执行恢复演练",
                severity=Severity.MEDIUM,
                category="backup",
                evidence={
                    "last_restore_drill_at": snapshot.backup.last_restore_drill_at,
                    "drill_interval_days": 90,
                },
                remediation="使用 ubuntuguard dbaudit drill 生成演练脚本，定期在演练库验证备份可恢复。",
                references=("等保 2.0 8.1.4.4 数据备份恢复",),
            )
        )
    return findings
