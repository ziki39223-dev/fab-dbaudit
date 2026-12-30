"""数据库审计快照采集器：通过本机 mysql / psql 客户端执行只读查询生成快照 JSON。

不引入新的 Python 依赖；需本机已安装 mysql 或 psql 客户端。
采集账号建议仅授予只读权限（PostgreSQL 查询 pg_authid / pg_hba_file_rules 需相应权限，
建议使用具备 pg_read_all_settings / pg_monitor 或 DBA 只读账号）。
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

Runner = Callable[[list[str], Mapping[str, str]], str]


class CollectorError(RuntimeError):
    """快照采集失败（客户端缺失、连接失败或查询报错）。"""

    def __init__(self, message: str, *, dependency: bool = False) -> None:
        super().__init__(message)
        self.dependency = dependency


def run_cli(argv: list[str], env_extra: Mapping[str, str], *, timeout: float = 20.0) -> str:
    """执行本机 CLI 并返回标准输出；失败抛出 CollectorError。"""
    env = os.environ.copy()
    env.update({k: str(v) for k, v in env_extra.items()})
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, env=env, check=False
        )
    except FileNotFoundError as exc:
        raise CollectorError(
            f"未找到命令 {argv[0]}，请先安装数据库客户端", dependency=True
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectorError(f"执行 {argv[0]} 超时（{timeout}s）") from exc
    if completed.returncode != 0:
        lines = (completed.stderr or completed.stdout or "").strip().splitlines()
        message = lines[-1] if lines else f"exit code {completed.returncode}"
        raise CollectorError(f"{argv[0]} 执行失败：{message}")
    return completed.stdout


# ---------- 通用解析辅助 ----------

def _to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "t", "true", "y", "yes", "on"}


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_kv(text: str) -> dict[str, str]:
    """解析两列制表符分隔输出（SHOW VARIABLES / pg_settings）。"""
    result: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 1)
        if len(parts) == 2:
            result[parts[0].strip()] = parts[1].strip()
    return result


# ---------- MySQL 解析 ----------

def parse_mysql_accounts(text: str) -> list[dict[str, Any]]:
    accounts: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        accounts.append(
            {
                "user": parts[0],
                "host": parts[1],
                "password_set": _to_bool(parts[2]),
                "locked": _to_bool(parts[3]),
            }
        )
    return accounts


def parse_mysql_grants(text: str) -> dict[str, Any]:
    """解析 SHOW GRANTS 输出为权限列表与 GRANT OPTION 标记。"""
    privileges: set[str] = set()
    grant_option = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        upper = line.upper()
        if "WITH GRANT OPTION" in upper:
            grant_option = True
        match = re.match(r"(?is)^GRANT\s+(.+?)\s+ON\s+.+\s+TO\s+", line)
        if not match:
            continue
        for part in match.group(1).split(","):
            item = part.strip().upper()
            if not item:
                continue
            if item == "GRANT OPTION":
                grant_option = True
                continue
            privileges.add(item)
    return {"privileges": sorted(privileges), "grant_option": grant_option}


def parse_mysql_processlist(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            duration = float(parts[0])
        except ValueError:
            continue
        sql = parts[3].replace("\\t", "\t").replace("\\n", "\n")
        rows.append(
            {
                "sql": sql,
                "duration_sec": duration,
                "user": parts[1],
                "db": parts[2],
            }
        )
    return rows


def parse_mysql_transactions(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            duration = float(parts[1])
        except ValueError:
            continue
        rows.append(
            {"pid": pid, "duration_sec": duration, "user": parts[2], "state": parts[3]}
        )
    return rows


def parse_mysql_lock_waits(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            waiting_pid = int(parts[0])
            blocking_pid = int(parts[1])
            wait_sec = float(parts[2])
        except ValueError:
            continue
        rows.append(
            {
                "waiting_pid": waiting_pid,
                "blocking_pid": blocking_pid,
                "wait_sec": wait_sec,
                "relation": parts[3],
            }
        )
    return rows


# ---------- PostgreSQL 解析 ----------

def parse_pg_roles(text: str) -> list[dict[str, Any]]:
    accounts: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        role = parts[0]
        if role.startswith("pg_"):
            continue
        can_login = _to_bool(parts[4])
        conn_limit = _to_int(parts[5], -1)
        accounts.append(
            {
                "role": role,
                "is_superuser": _to_bool(parts[1]),
                "can_create_role": _to_bool(parts[2]),
                "can_create_db": _to_bool(parts[3]),
                # 不可登录的角色（组角色）不参与“未设密码”判定
                "password_set": _to_bool(parts[6]) if can_login else True,
                "locked": _to_bool(parts[7]),
                "conn_limit": None if conn_limit < 0 else conn_limit,
            }
        )
    return accounts


def parse_pg_hba(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def parse_pg_activity_states(text: str) -> dict[str, int]:
    states: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        count = _to_int(parts[1], -1)
        if count < 0:
            continue
        states[parts[0].strip()] = count
    return {
        "current_connections": sum(states.values()),
        "active_connections": states.get("active", 0),
    }


def parse_pg_slow_queries(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            duration = float(parts[0])
        except ValueError:
            continue
        rows.append(
            {"sql": parts[3], "duration_sec": duration, "user": parts[1], "db": parts[2]}
        )
    return rows


def parse_pg_lock_waits(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            waiting = int(parts[0])
            blocking = int(parts[1])
            wait_sec = float(parts[2])
        except ValueError:
            continue
        rows.append(
            {
                "waiting_pid": waiting,
                "blocking_pid": blocking,
                "wait_sec": wait_sec,
                "relation": parts[3],
            }
        )
    return rows


def parse_pg_long_transactions(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            duration = float(parts[1])
        except ValueError:
            continue
        rows.append(
            {"pid": pid, "duration_sec": duration, "user": parts[2], "state": parts[3]}
        )
    return rows


# ---------- 只读采集 SQL ----------

MYSQL_ACCOUNTS_SQL = (
    "SELECT User, Host, "
    "IF(authentication_string = '', 0, 1) AS password_set, "
    "IF(account_locked = 'Y', 1, 0) AS locked "
    "FROM mysql.user ORDER BY User, Host"
)
MYSQL_HEALTH_SQL = (
    "SHOW GLOBAL VARIABLES WHERE Variable_name IN "
    "('max_connections','bind_address','local_infile');"
    "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running')"
)
MYSQL_SLOW_SQL = (
    "SELECT TIME, COALESCE(USER,''), COALESCE(DB,''), COALESCE(LEFT(INFO, 500), '') "
    "FROM information_schema.PROCESSLIST "
    "WHERE COMMAND NOT IN ('Sleep','Daemon') AND INFO IS NOT NULL AND TIME >= 2 "
    "ORDER BY TIME DESC LIMIT 20"
)
MYSQL_TX_SQL = (
    "SELECT t.trx_mysql_thread_id, "
    "ROUND(TIME_TO_SEC(TIMEDIFF(NOW(), t.trx_started)), 1), "
    "COALESCE(p.USER, ''), COALESCE(t.trx_state, '') "
    "FROM information_schema.innodb_trx t "
    "LEFT JOIN information_schema.processlist p ON p.ID = t.trx_mysql_thread_id "
    "WHERE TIME_TO_SEC(TIMEDIFF(NOW(), t.trx_started)) >= 10 "
    "ORDER BY t.trx_started ASC LIMIT 20"
)
MYSQL_LOCK_SQL = (
    "SELECT waiting_pid, blocking_pid, ROUND(wait_age_secs, 1), COALESCE(locked_table, '') "
    "FROM sys.innodb_lock_waits ORDER BY wait_age_secs DESC LIMIT 20"
)

PG_ROLES_SQL = (
    "SELECT r.rolname, r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolcanlogin, "
    "r.rolconnlimit, COALESCE(a.rolpassword IS NOT NULL, false), "
    "(r.rolvaliduntil IS NOT NULL AND r.rolvaliduntil < now()) "
    "FROM pg_roles r LEFT JOIN pg_authid a ON a.oid = r.oid ORDER BY r.rolname"
)
PG_HBA_SQL = (
    "SELECT type || ' ' || array_to_string(database, ',') || ' ' || "
    "array_to_string(user_name, ',') || ' ' || COALESCE(address, 'local') || ' ' || auth_method "
    "FROM pg_hba_file_rules ORDER BY line_number"
)
PG_SETTINGS_SQL = (
    "SELECT name, setting FROM pg_settings WHERE name IN ('max_connections','ssl')"
)
PG_STATES_SQL = (
    "SELECT COALESCE(state, ''), COUNT(*) FROM pg_stat_activity "
    "WHERE datname = current_database() GROUP BY state"
)
PG_SLOW_SQL = (
    "SELECT ROUND(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 3), "
    "COALESCE(usename, ''), COALESCE(datname, ''), COALESCE(LEFT(query, 500), '') "
    "FROM pg_stat_activity WHERE state = 'active' AND query_start IS NOT NULL "
    "AND now() - query_start > interval '2 seconds' AND pid <> pg_backend_pid() "
    "ORDER BY query_start ASC LIMIT 20"
)
PG_LOCK_SQL = (
    "SELECT pid, unnest(pg_blocking_pids(pid)), "
    "ROUND(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 0), "
    "COALESCE(wait_event_type || ':' || wait_event, '') "
    "FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0 "
    "ORDER BY query_start ASC"
)
PG_TX_SQL = (
    "SELECT pid, ROUND(EXTRACT(EPOCH FROM (now() - xact_start))::numeric, 1), "
    "COALESCE(usename, ''), COALESCE(state, '') FROM pg_stat_activity "
    "WHERE xact_start IS NOT NULL AND now() - xact_start > interval '10 seconds' "
    "ORDER BY xact_start ASC LIMIT 20"
)


def _backup_dict(
    last_backup_at: str | None, last_drill_at: str | None, schedule: str
) -> dict[str, Any]:
    enabled = bool(last_backup_at or last_drill_at or schedule)
    return {
        "enabled": enabled,
        "last_backup_at": last_backup_at,
        "last_restore_drill_at": last_drill_at,
        "schedule": schedule,
    }


def _mysql_argv(
    host: str, port: int, user: str, database: str, sql: str
) -> list[str]:
    argv = [
        "mysql",
        "--batch",
        "--skip-column-names",
        "-h",
        host,
        "-P",
        str(port),
        "-u",
        user,
        "--connect-timeout=5",
    ]
    if database:
        argv += ["-D", database]
    argv += ["-e", sql]
    return argv


def _psql_argv(
    host: str, port: int, user: str, database: str, sql: str
) -> list[str]:
    return [
        "psql",
        "-h",
        host,
        "-p",
        str(port),
        "-U",
        user,
        "-d",
        database,
        "-At",
        "-F",
        "\t",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ]


def collect_mysql(
    *,
    host: str = "127.0.0.1",
    port: int = 3306,
    user: str = "root",
    password: str = "",
    database: str = "",
    hostname: str | None = None,
    last_backup_at: str | None = None,
    last_drill_at: str | None = None,
    backup_schedule: str = "",
    runner: Runner | None = None,
) -> dict[str, Any]:
    """通过本机 mysql 客户端只读采集 MySQL 快照。"""
    run = runner or run_cli
    env = {"MYSQL_PWD": password} if password else {}

    def query(sql: str) -> str:
        return run(_mysql_argv(host, port, user, database, sql), env)

    warnings: list[str] = []

    def optional(sql: str, label: str) -> str:
        try:
            return query(sql)
        except CollectorError as exc:
            warnings.append(f"{label}: {exc}")
            return ""

    accounts: list[dict[str, Any]] = []
    for row in parse_mysql_accounts(query(MYSQL_ACCOUNTS_SQL)):
        user_esc = str(row["user"]).replace("'", "''")
        host_esc = str(row["host"]).replace("'", "''")
        grants = parse_mysql_grants(query(f"SHOW GRANTS FOR '{user_esc}'@'{host_esc}'"))
        accounts.append({**row, **grants})

    kv = parse_kv(query(MYSQL_HEALTH_SQL))
    config: dict[str, Any] = {}
    if "bind_address" in kv:
        config["bind_address"] = kv["bind_address"]
    if "local_infile" in kv:
        config["local_infile"] = _to_bool(kv["local_infile"])

    snapshot: dict[str, Any] = {
        "dialect": "mysql",
        "hostname": hostname or socket.gethostname(),
        "simulated": False,
        "collected_at": _utc_now(),
        "accounts": accounts,
        "health": {
            "max_connections": _to_int(kv.get("max_connections")),
            "current_connections": _to_int(kv.get("Threads_connected")),
            "active_connections": _to_int(kv.get("Threads_running")),
            "slow_queries": parse_mysql_processlist(optional(MYSQL_SLOW_SQL, "slow_queries")),
            "lock_waits": parse_mysql_lock_waits(optional(MYSQL_LOCK_SQL, "lock_waits")),
            "long_transactions": parse_mysql_transactions(
                optional(MYSQL_TX_SQL, "long_transactions")
            ),
        },
        "config": config,
        "backup": _backup_dict(last_backup_at, last_drill_at, backup_schedule),
    }
    if warnings:
        snapshot["collection_warnings"] = warnings
    return snapshot


def collect_postgres(
    *,
    host: str = "127.0.0.1",
    port: int = 5432,
    user: str = "postgres",
    password: str = "",
    database: str = "postgres",
    hostname: str | None = None,
    last_backup_at: str | None = None,
    last_drill_at: str | None = None,
    backup_schedule: str = "",
    runner: Runner | None = None,
) -> dict[str, Any]:
    """通过本机 psql 客户端只读采集 PostgreSQL 快照。"""
    run = runner or run_cli
    env = {"PGPASSWORD": password} if password else {}

    def query(sql: str) -> str:
        return run(_psql_argv(host, port, user, database or "postgres", sql), env)

    warnings: list[str] = []

    def optional(sql: str, label: str) -> str:
        try:
            return query(sql)
        except CollectorError as exc:
            warnings.append(f"{label}: {exc}")
            return ""

    accounts = parse_pg_roles(query(PG_ROLES_SQL))
    settings = parse_kv(query(PG_SETTINGS_SQL))
    config: dict[str, Any] = {}
    if "ssl" in settings:
        config["ssl"] = settings["ssl"].strip().lower() in {"on", "true", "1", "yes"}

    snapshot: dict[str, Any] = {
        "dialect": "postgres",
        "hostname": hostname or socket.gethostname(),
        "simulated": False,
        "collected_at": _utc_now(),
        "accounts": accounts,
        "pg_hba": parse_pg_hba(optional(PG_HBA_SQL, "pg_hba")),
        "health": {
            "max_connections": _to_int(settings.get("max_connections")),
            "current_connections": 0,
            "active_connections": 0,
            "slow_queries": parse_pg_slow_queries(optional(PG_SLOW_SQL, "slow_queries")),
            "lock_waits": parse_pg_lock_waits(optional(PG_LOCK_SQL, "lock_waits")),
            "long_transactions": parse_pg_long_transactions(optional(PG_TX_SQL, "long_transactions")),
        },
        "config": config,
        "backup": _backup_dict(last_backup_at, last_drill_at, backup_schedule),
    }
    states_text = optional(PG_STATES_SQL, "activity_states")
    if states_text:
        states = parse_pg_activity_states(states_text)
        snapshot["health"]["current_connections"] = states["current_connections"]
        snapshot["health"]["active_connections"] = states["active_connections"]
    if warnings:
        snapshot["collection_warnings"] = warnings
    return snapshot


def collect_snapshot(dialect: str, **kwargs: Any) -> dict[str, Any]:
    """按方言分发采集。kwargs 透传给 collect_mysql / collect_postgres。"""
    normalized = dialect.strip().lower()
    if normalized == "mysql":
        return collect_mysql(**kwargs)
    if normalized in {"postgres", "postgresql", "pg"}:
        return collect_postgres(**kwargs)
    raise CollectorError(f"不支持的 dialect：{dialect}（可选 mysql / postgres）")
