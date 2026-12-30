"""Fab 主机与数据库合规审计包：MySQL / PostgreSQL 账号权限审计、备份恢复演练脚本、等保 2.0 报告导出。

说明：审计对象为本地测试库、离线快照或经本机 CLI 只读采集的快照，不直接连接生产数据库。
"""

from .collector import CollectorError, collect_postgres, collect_snapshot, run_cli
from .drill import render_drill_script
from .engine import DbAuditResult, result_to_dict, run_db_audit
from .loader import load_sample_snapshot, load_snapshot, snapshot_from_dict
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
from .report import build_dengbao_report, render_audit_text, render_dengbao_html, render_dengbao_markdown

__all__ = [
    "BackupInfo",
    "CollectorError",
    "DbAccount",
    "DbAuditResult",
    "DbConfig",
    "DbHealth",
    "DbSnapshot",
    "LockWait",
    "LongTransaction",
    "SlowQuery",
    "build_dengbao_report",
    "collect_postgres",
    "collect_snapshot",
    "load_sample_snapshot",
    "load_snapshot",
    "render_audit_text",
    "render_dengbao_html",
    "render_dengbao_markdown",
    "render_drill_script",
    "result_to_dict",
    "run_cli",
    "run_db_audit",
    "snapshot_from_dict",
]
