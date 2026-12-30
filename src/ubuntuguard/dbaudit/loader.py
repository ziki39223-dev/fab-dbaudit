"""数据库审计快照加载（JSON 文件 / 内置模拟样例）。"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .models import (
    BackupInfo,
    DbAccount,
    DbConfig,
    DbHealth,
    DbSnapshot,
    LockWait,
    LongTransaction,
    SlowQuery,
)

# 内置模拟样例（虚拟数据，用于演示与自测，不代表真实生产库）
SAMPLE_SNAPSHOTS: dict[str, dict[str, Any]] = {
    "mysql": {
        "dialect": "mysql",
        "hostname": "db-mes-01 (simulated)",
        "simulated": True,
        "accounts": [
            {
                "user": "root",
                "host": "%",
                "password_set": True,
                "privileges": ["ALL PRIVILEGES", "GRANT OPTION"],
                "grant_option": True,
            },
            {
                "user": "root",
                "host": "localhost",
                "password_set": True,
                "privileges": ["ALL PRIVILEGES"],
                "grant_option": True,
            },
            {
                "user": "app_mes",
                "host": "10.10.%",
                "password_set": True,
                "privileges": ["SELECT", "INSERT", "UPDATE", "DELETE"],
            },
            {
                "user": "report",
                "host": "%",
                "password_set": False,
                "privileges": ["SELECT"],
            },
        ],
        "health": {
            "max_connections": 500,
            "current_connections": 430,
            "active_connections": 180,
            "slow_queries": [
                {
                    "sql": "SELECT l.lot_no, r.created_at FROM lot l JOIN lot_record r ON r.lot_id = l.id WHERE r.step_code = 'METRO' ORDER BY r.created_at DESC LIMIT 5000",
                    "duration_sec": 12.5,
                    "user": "report",
                    "db": "mes",
                }
            ],
            "lock_waits": [
                {"waiting_pid": 1024, "blocking_pid": 998, "wait_sec": 35.0, "relation": "lot_record"}
            ],
            "long_transactions": [
                {"pid": 998, "duration_sec": 120.0, "user": "app_mes", "state": "RUNNING"}
            ],
        },
        "config": {"bind_address": "0.0.0.0", "local_infile": True},
        "backup": {
            "enabled": True,
            "last_backup_at": "2026-12-20T02:00:00+00:00",
            "last_restore_drill_at": "2026-06-01T02:00:00+00:00",
            "schedule": "daily 02:00",
        },
    },
    "postgres": {
        "dialect": "postgres",
        "hostname": "pg-mes-01 (simulated)",
        "simulated": True,
        "accounts": [
            {"role": "postgres", "password_set": True, "is_superuser": True, "locked": False},
            {
                "role": "ops_admin",
                "password_set": True,
                "is_superuser": True,
                "can_create_role": True,
                "can_create_db": True,
            },
            {
                "role": "app_mes",
                "password_set": True,
                "can_create_db": True,
                "privileges": ["SELECT", "INSERT", "UPDATE", "DELETE"],
            },
            {"role": "readonly", "password_set": False, "privileges": ["SELECT"]},
        ],
        "pg_hba": [
            "local all all peer",
            "host all all 0.0.0.0/0 trust",
            "host all all 10.10.0.0/16 scram-sha-256",
        ],
        "health": {
            "max_connections": 200,
            "current_connections": 120,
            "active_connections": 40,
            "slow_queries": [
                {
                    "sql": "SELECT * FROM lot_record WHERE comment ILIKE '%timeout%'",
                    "duration_sec": 6.0,
                    "user": "report",
                    "db": "mes",
                }
            ],
            "lock_waits": [],
            "long_transactions": [],
        },
        "config": {"ssl": False},
        "backup": {"enabled": False},
    },
}


def _tuple_str(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    return ()


def _opt_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "t", "true", "y", "yes", "on"}


def snapshot_from_dict(data: dict[str, Any]) -> DbSnapshot:
    """把 JSON 字典解析为 DbSnapshot；字段缺失时使用安全默认值。"""
    dialect = str(data.get("dialect", "mysql")).lower()
    if dialect in {"pg", "postgresql"}:
        dialect = "postgres"

    accounts: list[DbAccount] = []
    for raw in data.get("accounts", []) or []:
        username = str(raw.get("user") or raw.get("username") or raw.get("role") or "")
        accounts.append(
            DbAccount(
                username=username,
                host=str(raw.get("host", "%")),
                password_set=bool(raw.get("password_set", True)),
                privileges=_tuple_str(raw.get("privileges")),
                grant_option=bool(raw.get("grant_option", False)),
                locked=bool(raw.get("locked", False)),
                is_superuser=bool(raw.get("is_superuser", False)),
                can_create_role=bool(raw.get("can_create_role", False)),
                can_create_db=bool(raw.get("can_create_db", False)),
                conn_limit=int(raw["conn_limit"]) if raw.get("conn_limit") is not None else None,
            )
        )

    health_raw = data.get("health", {}) or {}
    health = DbHealth(
        max_connections=int(health_raw.get("max_connections", 0) or 0),
        current_connections=int(health_raw.get("current_connections", 0) or 0),
        active_connections=int(health_raw.get("active_connections", 0) or 0),
        slow_queries=tuple(
            SlowQuery(
                sql=str(q.get("sql", "")),
                duration_sec=float(q.get("duration_sec", 0) or 0),
                user=str(q.get("user", "")),
                db=str(q.get("db", "")),
            )
            for q in health_raw.get("slow_queries", []) or []
        ),
        lock_waits=tuple(
            LockWait(
                waiting_pid=int(w.get("waiting_pid", 0) or 0),
                blocking_pid=int(w.get("blocking_pid", 0) or 0),
                wait_sec=float(w.get("wait_sec", 0) or 0),
                relation=str(w.get("relation", "")),
            )
            for w in health_raw.get("lock_waits", []) or []
        ),
        long_transactions=tuple(
            LongTransaction(
                pid=int(t.get("pid", 0) or 0),
                duration_sec=float(t.get("duration_sec", 0) or 0),
                user=str(t.get("user", "")),
                state=str(t.get("state", "")),
            )
            for t in health_raw.get("long_transactions", []) or []
        ),
    )

    backup_raw = data.get("backup", {}) or {}
    backup = BackupInfo(
        enabled=bool(backup_raw.get("enabled", False)),
        last_backup_at=backup_raw.get("last_backup_at"),
        last_restore_drill_at=backup_raw.get("last_restore_drill_at"),
        schedule=str(backup_raw.get("schedule", "")),
    )

    config_raw = data.get("config", {}) or {}
    config = DbConfig(
        bind_address=(
            str(config_raw["bind_address"])
            if config_raw.get("bind_address") is not None
            else None
        ),
        local_infile=_opt_bool(config_raw.get("local_infile")),
        ssl=_opt_bool(config_raw.get("ssl")),
    )

    return DbSnapshot(
        dialect=dialect,
        hostname=str(data.get("hostname", "unknown-host")),
        accounts=tuple(accounts),
        health=health,
        pg_hba_rules=_tuple_str(data.get("pg_hba", [])),
        backup=backup,
        config=config,
        simulated=bool(data.get("simulated", False)),
    )


def load_snapshot(path: Path) -> DbSnapshot:
    return snapshot_from_dict(json.loads(path.read_text(encoding="utf-8")))


def load_sample_snapshot(dialect: str = "mysql") -> DbSnapshot:
    key = "postgres" if dialect in {"postgres", "pg", "postgresql"} else "mysql"
    return snapshot_from_dict(copy.deepcopy(SAMPLE_SNAPSHOTS[key]))
