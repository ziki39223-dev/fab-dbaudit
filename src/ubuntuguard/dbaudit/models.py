"""数据库合规审计数据模型（离线快照或 CLI 只读采集快照，不直接连接生产数据库）。"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DbAccount:
    """数据库账号（MySQL user@host 或 PostgreSQL role）。"""

    username: str
    host: str = "%"
    password_set: bool = True
    privileges: tuple[str, ...] = ()
    grant_option: bool = False
    locked: bool = False
    is_superuser: bool = False
    can_create_role: bool = False
    can_create_db: bool = False
    conn_limit: int | None = None


@dataclass(frozen=True)
class SlowQuery:
    sql: str
    duration_sec: float
    user: str = ""
    db: str = ""


@dataclass(frozen=True)
class LockWait:
    waiting_pid: int
    blocking_pid: int
    wait_sec: float
    relation: str = ""


@dataclass(frozen=True)
class LongTransaction:
    pid: int
    duration_sec: float
    user: str = ""
    state: str = ""


@dataclass(frozen=True)
class DbHealth:
    max_connections: int = 0
    current_connections: int = 0
    active_connections: int = 0
    slow_queries: tuple[SlowQuery, ...] = ()
    lock_waits: tuple[LockWait, ...] = ()
    long_transactions: tuple[LongTransaction, ...] = ()


@dataclass(frozen=True)
class BackupInfo:
    enabled: bool = False
    last_backup_at: str | None = None
    last_restore_drill_at: str | None = None
    schedule: str = ""


@dataclass(frozen=True)
class DbConfig:
    """数据库安全配置项（字段为 None 表示快照未采集，不参与规则判定）。"""

    bind_address: str | None = None
    local_infile: bool | None = None
    ssl: bool | None = None


@dataclass(frozen=True)
class DbSnapshot:
    """一次数据库审计快照。dialect 为 mysql 或 postgres。"""

    dialect: str
    hostname: str
    accounts: tuple[DbAccount, ...] = ()
    health: DbHealth = field(default_factory=DbHealth)
    pg_hba_rules: tuple[str, ...] = ()
    backup: BackupInfo = field(default_factory=BackupInfo)
    config: DbConfig = field(default_factory=DbConfig)
    simulated: bool = True
