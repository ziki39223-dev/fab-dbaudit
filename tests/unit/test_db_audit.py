"""Fab 主机与数据库合规审计测试：账号权限、健康巡检、备份恢复、等保报告与 CLI。"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ubuntuguard.cli.main import main
from ubuntuguard.dbaudit import (
    BackupInfo,
    DbAccount,
    DbConfig,
    DbHealth,
    DbSnapshot,
    LockWait,
    LongTransaction,
    SlowQuery,
    build_dengbao_report,
    load_sample_snapshot,
    render_audit_text,
    render_dengbao_html,
    render_dengbao_markdown,
    render_drill_script,
    result_to_dict,
    run_db_audit,
    snapshot_from_dict,
)
from ubuntuguard.exit_codes import ExitCode
from ubuntuguard.models import Severity

FIXED_NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def _mysql_snapshot(accounts: tuple[DbAccount, ...], health: DbHealth | None = None,
                    backup: BackupInfo | None = None) -> DbSnapshot:
    return DbSnapshot(
        dialect="mysql",
        hostname="db-test-01",
        accounts=accounts,
        health=health or DbHealth(),
        backup=backup or BackupInfo(enabled=True,
                                    last_backup_at="2026-12-28T02:00:00+00:00",
                                    last_restore_drill_at="2026-12-01T02:00:00+00:00"),
    )


def test_mysql_account_rules() -> None:
    snapshot = _mysql_snapshot(
        (
            DbAccount(username="root", host="%", privileges=("ALL PRIVILEGES",), grant_option=True),
            DbAccount(username="report", host="%", password_set=False, privileges=("SELECT",)),
            DbAccount(username="", host="%", password_set=False),
            DbAccount(username="app_mes", host="%", privileges=("ALL PRIVILEGES",)),
            DbAccount(username="readonly", host="10.10.%", privileges=("SELECT",)),
        )
    )
    result = run_db_audit(snapshot, now=FIXED_NOW)
    ids = {f.id for f in result.findings}
    assert "DB-MYSQL-ROOT-REMOTE" in ids
    assert "DB-MYSQL-EMPTY-PASSWORD" in ids
    assert "DB-MYSQL-ANON-ACCOUNT" in ids
    assert "DB-MYSQL-GRANT-OPTION" in ids
    assert "DB-MYSQL-WILDCARD-PRIVILEGE" in ids
    # 合规账号 readonly 不产生 finding
    assert all(f.evidence.get("user") != "readonly" for f in result.findings)
    assert result.accounts_checked == 5


def test_mysql_root_localhost_is_not_remote_finding() -> None:
    snapshot = _mysql_snapshot(
        (DbAccount(username="root", host="localhost", privileges=("ALL PRIVILEGES",)),)
    )
    result = run_db_audit(snapshot, now=FIXED_NOW)
    assert not any(f.id == "DB-MYSQL-ROOT-REMOTE" for f in result.findings)


def test_postgres_account_and_hba_rules() -> None:
    snapshot = DbSnapshot(
        dialect="postgres",
        hostname="pg-test-01",
        accounts=(
            DbAccount(username="postgres", is_superuser=True),
            DbAccount(username="ops_admin", is_superuser=True),
            DbAccount(username="role_mgr", can_create_role=True),
            DbAccount(username="app_mes", can_create_db=True),
            DbAccount(username="readonly", password_set=False),
        ),
        pg_hba_rules=("local all all peer", "host all all 0.0.0.0/0 trust"),
        backup=BackupInfo(
            enabled=True,
            last_backup_at="2026-12-28T02:00:00+00:00",
            last_restore_drill_at="2026-12-01T02:00:00+00:00",
        ),
    )
    result = run_db_audit(snapshot, now=FIXED_NOW)
    ids = [f.id for f in result.findings]
    assert "DB-PG-SUPERUSER" in ids
    assert "DB-PG-CREATE-ROLE" in ids
    assert "DB-PG-CREATE-DB" in ids
    assert "DB-PG-NO-PASSWORD" in ids
    assert "DB-PG-TRUST-HBA" in ids
    # 默认 postgres 超级用户不重复报
    superuser_findings = [f for f in result.findings if f.id == "DB-PG-SUPERUSER"]
    assert len(superuser_findings) == 1
    assert superuser_findings[0].evidence["role"] == "ops_admin"
    assert superuser_findings[0].severity == Severity.HIGH


def test_health_rules() -> None:
    health = DbHealth(
        max_connections=500,
        current_connections=430,
        active_connections=180,
        slow_queries=(SlowQuery(sql="SELECT * FROM lot", duration_sec=12.5, user="report", db="mes"),),
        lock_waits=(LockWait(waiting_pid=1, blocking_pid=2, wait_sec=35.0, relation="lot"),),
        long_transactions=(LongTransaction(pid=2, duration_sec=120.0, user="app", state="RUNNING"),),
    )
    result = run_db_audit(_mysql_snapshot((), health=health), now=FIXED_NOW)
    by_id = {f.id: f for f in result.findings}
    assert by_id["DB-HEALTH-CONNECTIONS-HIGH"].severity == Severity.MEDIUM
    assert by_id["DB-HEALTH-CONNECTIONS-HIGH"].evidence["usage_percent"] == 86.0
    assert by_id["DB-HEALTH-SLOW-QUERY"].severity == Severity.MEDIUM
    assert by_id["DB-HEALTH-SLOW-QUERY"].evidence["duration_sec"] == 12.5
    assert by_id["DB-HEALTH-LOCK-WAIT"].severity == Severity.HIGH
    assert by_id["DB-HEALTH-LONG-TRANSACTION"].severity == Severity.MEDIUM


def test_health_rules_quiet_when_healthy() -> None:
    health = DbHealth(
        max_connections=500,
        current_connections=120,
        slow_queries=(SlowQuery(sql="SELECT 1", duration_sec=0.5),),
        lock_waits=(),
        long_transactions=(LongTransaction(pid=1, duration_sec=2.0),),
    )
    result = run_db_audit(_mysql_snapshot((), health=health), now=FIXED_NOW)
    assert result.findings == ()


def test_backup_rules() -> None:
    disabled = DbSnapshot(dialect="mysql", hostname="h", backup=BackupInfo(enabled=False))
    ids = {f.id for f in run_db_audit(disabled, now=FIXED_NOW).findings}
    assert ids == {"DB-BACKUP-MISSING"}

    stale = DbSnapshot(
        dialect="mysql",
        hostname="h",
        backup=BackupInfo(
            enabled=True,
            last_backup_at="2026-12-20T02:00:00+00:00",
            last_restore_drill_at="2026-06-01T02:00:00+00:00",
        ),
    )
    ids = {f.id for f in run_db_audit(stale, now=FIXED_NOW).findings}
    assert "DB-BACKUP-STALE" in ids
    assert "DB-BACKUP-DRILL-MISSING" in ids

    fresh = DbSnapshot(
        dialect="mysql",
        hostname="h",
        backup=BackupInfo(
            enabled=True,
            last_backup_at="2026-12-28T02:00:00+00:00",
            last_restore_drill_at="2026-12-01T02:00:00+00:00",
        ),
    )
    assert run_db_audit(fresh, now=FIXED_NOW).findings == ()


def test_sample_snapshots_produce_findings() -> None:
    mysql_result = run_db_audit(load_sample_snapshot("mysql"), now=FIXED_NOW)
    assert mysql_result.simulated is True
    assert mysql_result.dialect == "mysql"
    mysql_ids = {f.id for f in mysql_result.findings}
    assert {
        "DB-MYSQL-ROOT-REMOTE",
        "DB-MYSQL-EMPTY-PASSWORD",
        "DB-HEALTH-SLOW-QUERY",
        "DB-BACKUP-DRILL-MISSING",
    } <= mysql_ids
    payload = result_to_dict(mysql_result)
    assert payload["total_findings"] == len(mysql_result.findings)
    assert payload["by_severity"]["critical"] >= 1

    pg_result = run_db_audit(load_sample_snapshot("postgres"), now=FIXED_NOW)
    pg_ids = {f.id for f in pg_result.findings}
    assert {"DB-PG-SUPERUSER", "DB-PG-TRUST-HBA", "DB-BACKUP-MISSING"} <= pg_ids


def test_snapshot_from_dict_tolerant() -> None:
    snapshot = snapshot_from_dict({"dialect": "postgresql", "accounts": [{"role": "app"}]})
    assert snapshot.dialect == "postgres"
    assert snapshot.accounts[0].username == "app"
    assert snapshot.accounts[0].password_set is True
    text = render_audit_text(run_db_audit(snapshot, now=FIXED_NOW))
    assert "database audit" in text


def test_dengbao_report_markdown_and_html(tmp_path: Path) -> None:
    snapshot = load_sample_snapshot("mysql")
    result = run_db_audit(snapshot, now=FIXED_NOW)
    report = build_dengbao_report(result, snapshot)
    assert report["overall"]["score"] < 100
    assert len(report["controls"]) == 4
    assert {c["item"] for c in report["controls"]} == {"8.1.4.1", "8.1.4.2", "8.1.4.3", "8.1.4.4"}
    for control in report["controls"]:
        assert control["status"] in {"符合", "不符合"}
        assert control["findings_count"] == len(control["findings"])
    assert all(f["control"] in {"8.1.4.1", "8.1.4.2", "8.1.4.3", "8.1.4.4"} for f in report["findings"])

    md = render_dengbao_markdown(report)
    assert "# Fab 主机与数据库合规检查报告" in md
    assert "等保 2.0" in md
    assert "身份鉴别" in md
    assert "数据备份恢复" in md
    assert "DB-MYSQL-ROOT-REMOTE" in md
    assert "模拟数据" in md

    html_doc = render_dengbao_html(report)
    assert "<!DOCTYPE html>" in html_doc
    assert "等保控制项检查结果" in html_doc
    assert "DB-MYSQL-ROOT-REMOTE" in html_doc
    assert "sev-critical" in html_doc

    # 报告导出 CLI（HTML / Markdown 文件）
    md_out = tmp_path / "report.md"
    html_out = tmp_path / "report.html"
    assert main(["dbaudit", "report", "--format", "markdown", "--out", str(md_out)]) == ExitCode.OK
    assert main(["dbaudit", "report", "--format", "html", "--out", str(html_out)]) == ExitCode.OK
    assert "等保 2.0" in md_out.read_text(encoding="utf-8")
    assert "合规检查报告" in html_out.read_text(encoding="utf-8")


def test_dengbao_html_escapes_evidence() -> None:
    snapshot = DbSnapshot(
        dialect="mysql",
        hostname="db-<script>alert(1)</script>",
        accounts=(DbAccount(username="root", host="%", password_set=False),),
    )
    report = build_dengbao_report(run_db_audit(snapshot, now=FIXED_NOW), snapshot)
    html_doc = render_dengbao_html(report)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc


def test_drill_scripts() -> None:
    mysql_script = render_drill_script("mysql", db_name="mes", backup_dir="/tmp/bak")
    assert mysql_script.startswith("#!/usr/bin/env bash")
    assert "set -euo pipefail" in mysql_script
    assert "mysqldump" in mysql_script and "--single-transaction" in mysql_script
    assert "gunzip -c" in mysql_script and "mysql" in mysql_script
    assert "sha256sum" in mysql_script
    assert "DROP DATABASE IF EXISTS" in mysql_script
    assert "/tmp/bak" in mysql_script and "DB_NAME:-mes" in mysql_script

    pg_script = render_drill_script("postgres", db_name="mes", backup_dir="/tmp/bak")
    assert "pg_dump -Fc" in pg_script
    assert "pg_restore" in pg_script
    assert "createdb" in pg_script and "dropdb" in pg_script
    assert "pg_tables" in pg_script


def test_cli_dbaudit_audit_and_drill(tmp_path: Path, capsys) -> None:
    code = main(["--json", "dbaudit", "audit", "--sample", "mysql"])
    assert code == ExitCode.OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["dialect"] == "mysql"
    assert payload["total_findings"] >= 4

    code = main(["--json", "dbaudit", "audit", "--sample", "postgres", "--fail-on", "high"])
    assert code == ExitCode.AUDIT_FINDINGS
    assert json.loads(capsys.readouterr().out)["dialect"] == "postgres"

    script_path = tmp_path / "scripts" / "drill.sh"
    code = main(
        [
            "dbaudit",
            "drill",
            "--dialect",
            "postgres",
            "--db-name",
            "mes",
            "--out",
            str(script_path),
        ]
    )
    assert code == ExitCode.OK
    assert "pg_dump" in script_path.read_text(encoding="utf-8")
    capsys.readouterr()  # 清空 drill 的文本输出

    # 自定义输入快照文件（备份/演练时间用相对当前时间，避免日期推移导致用例过期）
    now_dt = datetime.now(timezone.utc)
    snapshot_file = tmp_path / "snapshot.json"
    snapshot_file.write_text(
        json.dumps(
            {
                "dialect": "mysql",
                "hostname": "custom-host",
                "accounts": [{"user": "root", "host": "localhost", "password_set": True}],
                "backup": {
                    "enabled": True,
                    "last_backup_at": (now_dt - timedelta(hours=2)).isoformat(timespec="seconds"),
                    "last_restore_drill_at": (now_dt - timedelta(days=10)).isoformat(
                        timespec="seconds"
                    ),
                },
            }
        ),
        encoding="utf-8",
    )
    code = main(["--json", "dbaudit", "audit", "--input", str(snapshot_file)])
    assert code == ExitCode.OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["hostname"] == "custom-host"
    assert payload["total_findings"] == 0

    # 缺少子动作返回用法错误
    assert main(["dbaudit"]) == ExitCode.USAGE


# ---------- M6：配置合规规则 + 只读采集器 ----------

def test_mysql_and_postgres_config_rules() -> None:
    fresh_backup = BackupInfo(
        enabled=True,
        last_backup_at="2026-12-28T02:00:00+00:00",
        last_restore_drill_at="2026-12-20T02:00:00+00:00",
    )
    mysql_snapshot = DbSnapshot(
        dialect="mysql",
        hostname="db-config-mysql",
        backup=fresh_backup,
        config=DbConfig(bind_address="0.0.0.0", local_infile=True),
    )
    mysql_findings = {f.id: f for f in run_db_audit(mysql_snapshot, now=FIXED_NOW).findings}
    assert mysql_findings["DB-MYSQL-BIND-WILDCARD"].severity == Severity.HIGH
    assert mysql_findings["DB-MYSQL-BIND-WILDCARD"].evidence["bind_address"] == "0.0.0.0"
    assert mysql_findings["DB-MYSQL-LOCAL-INFILE"].severity == Severity.MEDIUM

    pg_snapshot = DbSnapshot(
        dialect="postgres",
        hostname="db-config-pg",
        backup=fresh_backup,
        config=DbConfig(ssl=False),
    )
    pg_ids = {f.id for f in run_db_audit(pg_snapshot, now=FIXED_NOW).findings}
    assert pg_ids == {"DB-PG-SSL-OFF"}

    # 未采集 config 的旧快照不产生配置类 finding（向后兼容）
    legacy = DbSnapshot(dialect="mysql", hostname="legacy", backup=fresh_backup)
    assert run_db_audit(legacy, now=FIXED_NOW).findings == ()


def test_collector_parsers() -> None:
    from ubuntuguard.dbaudit.collector import (
        parse_kv,
        parse_mysql_accounts,
        parse_mysql_grants,
        parse_mysql_lock_waits,
        parse_mysql_processlist,
        parse_mysql_transactions,
        parse_pg_activity_states,
        parse_pg_hba,
        parse_pg_lock_waits,
        parse_pg_long_transactions,
        parse_pg_roles,
        parse_pg_slow_queries,
    )

    assert parse_kv("max_connections\t500\nbind_address\t0.0.0.0\n") == {
        "max_connections": "500",
        "bind_address": "0.0.0.0",
    }

    accounts = parse_mysql_accounts("root\t%\t1\tN\nreport\t%\t0\tN\n")
    assert accounts == [
        {"user": "root", "host": "%", "password_set": True, "locked": False},
        {"user": "report", "host": "%", "password_set": False, "locked": False},
    ]

    grants = parse_mysql_grants(
        "GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION\n"
        "GRANT SELECT, INSERT ON `mes`.* TO `app`@`%`\n"
    )
    assert grants["privileges"] == ["ALL PRIVILEGES", "INSERT", "SELECT"]
    assert grants["grant_option"] is True
    plain = parse_mysql_grants("GRANT USAGE ON *.* TO `readonly`@`10.10.%`\n")
    assert plain == {"privileges": ["USAGE"], "grant_option": False}

    slow = parse_mysql_processlist("12.5\treport\tmes\tSELECT 1\n")
    assert slow[0]["duration_sec"] == 12.5 and slow[0]["db"] == "mes"
    tx = parse_mysql_transactions("998\t120.0\tapp_mes\tRUNNING\n")
    assert tx == [{"pid": 998, "duration_sec": 120.0, "user": "app_mes", "state": "RUNNING"}]
    locks = parse_mysql_lock_waits("1024\t998\t35.0\tlot_record\n")
    assert locks == [
        {"waiting_pid": 1024, "blocking_pid": 998, "wait_sec": 35.0, "relation": "lot_record"}
    ]

    roles_text = (
        "postgres\tt\tt\tt\tt\t-1\tt\tf\n"
        "ops_admin\tt\tt\tt\tt\t-1\tt\tf\n"
        "app_mes\tf\tf\tt\tt\t10\tf\tf\n"
        "group_ro\tf\tf\tf\tf\t-1\tf\tf\n"
        "pg_monitor\tf\tf\tf\tf\t-1\tf\tf\n"
    )
    roles = parse_pg_roles(roles_text)
    names = [r["role"] for r in roles]
    assert names == ["postgres", "ops_admin", "app_mes", "group_ro"]  # pg_* 系统角色被过滤
    app_role = next(r for r in roles if r["role"] == "app_mes")
    assert app_role["password_set"] is False and app_role["conn_limit"] == 10
    group_role = next(r for r in roles if r["role"] == "group_ro")
    assert group_role["password_set"] is True  # 不可登录角色不判未设密码

    assert parse_pg_hba("local all all local peer\nhost all all 0.0.0.0/0 trust\n") == [
        "local all all local peer",
        "host all all 0.0.0.0/0 trust",
    ]
    states = parse_pg_activity_states("active\t40\nidle\t80\n")
    assert states == {"current_connections": 120, "active_connections": 40}
    assert parse_pg_slow_queries("6.0\treport\tmes\tSELECT 1\n")[0]["duration_sec"] == 6.0
    assert parse_pg_lock_waits("1024\t998\t35\tLock:relation\n")[0]["waiting_pid"] == 1024
    assert parse_pg_long_transactions("998\t120.0\tapp_mes\tidle in transaction\n")[0]["pid"] == 998


def test_collect_mysql_snapshot_with_fake_runner() -> None:
    from ubuntuguard.dbaudit.collector import collect_mysql

    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_runner(argv: list[str], env: dict[str, str]) -> str:
        calls.append((argv, dict(env)))
        sql = argv[-1]
        if "FROM mysql.user" in sql:
            return "root\t%\t1\tN\nreport\t%\t0\tN\n"
        if sql.startswith("SHOW GRANTS FOR 'root'@'%'"):
            return "GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION\n"
        if sql.startswith("SHOW GRANTS FOR 'report'@'%'"):
            return "GRANT SELECT ON `mes`.* TO `report`@`%`\n"
        if "SHOW GLOBAL VARIABLES" in sql:
            return (
                "max_connections\t500\nbind_address\t0.0.0.0\nlocal_infile\tON\n"
                "Threads_connected\t430\nThreads_running\t180\n"
            )
        if "information_schema.PROCESSLIST" in sql:
            return "12.5\treport\tmes\tSELECT * FROM lot\n"
        if "information_schema.innodb_trx" in sql:
            return "998\t120.0\tapp_mes\tRUNNING\n"
        if "sys.innodb_lock_waits" in sql:
            return "1024\t998\t35.0\tlot_record\n"
        raise AssertionError(f"unexpected sql: {sql}")

    data = collect_mysql(
        host="db.local",
        port=3306,
        user="audit",
        password="secret",
        hostname="db-mes-01",
        runner=fake_runner,
    )
    assert data["dialect"] == "mysql"
    assert data["simulated"] is False
    assert data["hostname"] == "db-mes-01"
    assert data["config"] == {"bind_address": "0.0.0.0", "local_infile": True}
    root = next(a for a in data["accounts"] if a["user"] == "root")
    assert root["privileges"] == ["ALL PRIVILEGES"]
    assert root["grant_option"] is True
    assert data["health"]["max_connections"] == 500
    assert data["health"]["current_connections"] == 430
    assert data["health"]["active_connections"] == 180
    assert data["health"]["slow_queries"][0]["duration_sec"] == 12.5
    assert data["health"]["lock_waits"][0]["waiting_pid"] == 1024
    assert data["health"]["long_transactions"][0]["pid"] == 998
    assert calls and calls[0][1].get("MYSQL_PWD") == "secret"

    result = run_db_audit(snapshot_from_dict(data))
    ids = {f.id for f in result.findings}
    assert {
        "DB-MYSQL-ROOT-REMOTE",
        "DB-MYSQL-EMPTY-PASSWORD",
        "DB-MYSQL-BIND-WILDCARD",
        "DB-MYSQL-LOCAL-INFILE",
        "DB-HEALTH-CONNECTIONS-HIGH",
        "DB-HEALTH-SLOW-QUERY",
        "DB-HEALTH-LOCK-WAIT",
        "DB-HEALTH-LONG-TRANSACTION",
        "DB-BACKUP-MISSING",
    } <= ids
    assert result.simulated is False


def test_collect_postgres_snapshot_with_fake_runner() -> None:
    from ubuntuguard.dbaudit.collector import collect_postgres

    def fake_runner(argv: list[str], env: dict[str, str]) -> str:
        sql = argv[-1]
        if "FROM pg_roles" in sql:
            return (
                "postgres\tt\tt\tt\tt\t-1\tt\tf\n"
                "ops_admin\tt\tt\tt\tt\t-1\tt\tf\n"
                "app_mes\tf\tf\tt\tt\t10\tf\tf\n"
                "pg_monitor\tf\tf\tf\tf\t-1\tf\tf\n"
            )
        if "FROM pg_hba_file_rules" in sql:
            return "local all all local peer\nhost all all 0.0.0.0/0 trust\n"
        if "FROM pg_settings" in sql:
            return "max_connections\t200\nssl\toff\n"
        if "GROUP BY state" in sql:
            return "active\t40\nidle\t80\n"
        if "pg_blocking_pids" in sql:
            return "1024\t998\t35\tLock:relation\n"
        if "xact_start IS NOT NULL" in sql:
            return "998\t120.0\tapp_mes\tidle in transaction\n"
        if "query_start > interval" in sql:
            return "6.0\treport\tmes\tSELECT * FROM lot\n"
        raise AssertionError(f"unexpected sql: {sql}")

    data = collect_postgres(
        host="pg.local",
        user="audit",
        password="pgsecret",
        database="mes",
        hostname="pg-mes-01",
        last_backup_at="2026-12-28T02:00:00+00:00",
        last_drill_at="2026-12-20T02:00:00+00:00",
        backup_schedule="daily 02:00",
        runner=fake_runner,
    )
    assert data["dialect"] == "postgres"
    assert data["simulated"] is False
    assert data["config"] == {"ssl": False}
    assert data["pg_hba"] == ["local all all local peer", "host all all 0.0.0.0/0 trust"]
    assert [a["role"] for a in data["accounts"]] == ["postgres", "ops_admin", "app_mes"]
    assert data["health"]["current_connections"] == 120
    assert data["health"]["active_connections"] == 40

    result = run_db_audit(snapshot_from_dict(data))
    ids = {f.id for f in result.findings}
    assert {
        "DB-PG-SUPERUSER",
        "DB-PG-TRUST-HBA",
        "DB-PG-SSL-OFF",
        "DB-HEALTH-SLOW-QUERY",
        "DB-HEALTH-LOCK-WAIT",
        "DB-HEALTH-LONG-TRANSACTION",
    } <= ids


def test_run_cli_missing_binary_reports_dependency() -> None:
    from ubuntuguard.dbaudit.collector import CollectorError, run_cli

    with pytest.raises(CollectorError) as excinfo:
        run_cli(["definitely-not-installed-db-cli-xyz"], {})
    assert excinfo.value.dependency is True


def test_cli_dbaudit_collect(tmp_path: Path, capsys, monkeypatch) -> None:
    from ubuntuguard.dbaudit import collector as collector_mod

    def fake_runner(argv: list[str], env: dict[str, str]) -> str:
        sql = argv[-1]
        if "FROM mysql.user" in sql:
            return "root\tlocalhost\t1\tN\n"
        if sql.startswith("SHOW GRANTS FOR"):
            return "GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost`\n"
        if "SHOW GLOBAL VARIABLES" in sql:
            return (
                "max_connections\t200\nbind_address\t127.0.0.1\nlocal_infile\tOFF\n"
                "Threads_connected\t10\nThreads_running\t2\n"
            )
        return ""

    monkeypatch.setattr(collector_mod, "run_cli", fake_runner)
    out = tmp_path / "collected.json"
    code = main(
        [
            "dbaudit",
            "collect",
            "--dialect",
            "mysql",
            "--hostname",
            "db-collect-01",
            "--out",
            str(out),
        ]
    )
    assert code == ExitCode.OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["dialect"] == "mysql"
    assert payload["hostname"] == "db-collect-01"
    assert payload["simulated"] is False
    assert payload["accounts"][0]["user"] == "root"
    capsys.readouterr()

    # 采集产物可直接作为 audit 输入，且报告标记为“采集快照”
    code = main(["--json", "dbaudit", "audit", "--input", str(out)])
    assert code == ExitCode.OK
    audit_payload = json.loads(capsys.readouterr().out)
    assert audit_payload["hostname"] == "db-collect-01"
    assert audit_payload["simulated"] is False

    # 缺少 --out：argparse 以退出码 2 结束
    with pytest.raises(SystemExit) as excinfo:
        main(["dbaudit", "collect", "--dialect", "mysql"])
    assert excinfo.value.code == 2
