"""Fab 主机与数据库合规审计包：MySQL / PostgreSQL 账号权限审计、备份恢复演练脚本、等保 2.0 报告导出。

说明：审计对象为本地测试库或离线快照（模拟样例），不连接生产数据库。
"""

from .drill import render_drill_script
from .engine import DbAuditResult, result_to_dict, run_db_audit
from .loader import load_sample_snapshot, load_snapshot, snapshot_from_dict
from .models import BackupInfo, DbAccount, DbHealth, DbSnapshot, LockWait, LongTransaction, SlowQuery
from .report import build_dengbao_report, render_audit_text, render_dengbao_html, render_dengbao_markdown

__all__ = [
    "BackupInfo",
    "DbAccount",
    "DbAuditResult",
    "DbHealth",
    "DbSnapshot",
    "LockWait",
    "LongTransaction",
    "SlowQuery",
    "build_dengbao_report",
    "load_sample_snapshot",
    "load_snapshot",
    "render_audit_text",
    "render_dengbao_html",
    "render_dengbao_markdown",
    "render_drill_script",
    "result_to_dict",
    "run_db_audit",
    "snapshot_from_dict",
]
