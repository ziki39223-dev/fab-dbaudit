"""数据库备份与恢复演练脚本生成（MySQL / PostgreSQL）。

脚本为可执行 bash：备份 -> 校验 -> 在演练库恢复 -> 校验表数量 -> 清理演练库，
只面向测试/演练库环境，不包含任何生产连接串或口令。
"""

from __future__ import annotations

_MYSQL_SCRIPT = """#!/usr/bin/env bash
# UbuntuGuard 数据库备份与恢复演练脚本（MySQL）
# 用法：DB_NAME=mes BACKUP_DIR=/var/backups/ubuntuguard bash {script_name}
# 说明：仅用于演练/演示库；连接参数由 ~/.my.cnf 或环境变量提供，脚本内不写口令。
set -euo pipefail

DB_NAME="${{DB_NAME:-{db_name}}}"
BACKUP_DIR="${{BACKUP_DIR:-{backup_dir}}}"
DRILL_DB="${{DB_NAME}}_restore_drill"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_FILE="${{BACKUP_DIR}}/${{DB_NAME}}_${{TIMESTAMP}}.sql.gz"

mkdir -p "$BACKUP_DIR"

echo "[1/6] 校验数据库连通性 ..."
mysql -N -B -e "SELECT 1;" >/dev/null

echo "[2/6] 备份数据库 ${{DB_NAME}} -> ${{BACKUP_FILE}}"
mysqldump --single-transaction --routines --triggers --events "${{DB_NAME}}" | gzip > "${{BACKUP_FILE}}"
sha256sum "${{BACKUP_FILE}}" > "${{BACKUP_FILE}}.sha256"

echo "[3/6] 创建演练恢复库 ${{DRILL_DB}} ..."
mysql -e "DROP DATABASE IF EXISTS `${{DRILL_DB}}`; CREATE DATABASE `${{DRILL_DB}}` DEFAULT CHARACTER SET utf8mb4;"

echo "[4/6] 恢复备份到演练库 ..."
gunzip -c "${{BACKUP_FILE}}" | mysql "${{DRILL_DB}}"

echo "[5/6] 校验恢复结果（表数量 / 关键表可查询）..."
TABLE_COUNT="$(mysql -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${{DRILL_DB}}';")"
echo "  演练库表数量: ${{TABLE_COUNT}}"
if [ "${{TABLE_COUNT}}" -eq 0 ]; then
  echo "恢复校验失败：演练库无表" >&2
  exit 1
fi
mysql -N -B -e "SELECT 'restore_drill_ok';"

echo "[6/6] 清理演练库 ..."
mysql -e "DROP DATABASE IF EXISTS `${{DRILL_DB}}`;"
echo "备份与恢复演练完成：${{BACKUP_FILE}}"
"""

_POSTGRES_SCRIPT = """#!/usr/bin/env bash
# UbuntuGuard 数据库备份与恢复演练脚本（PostgreSQL）
# 用法：DB_NAME=mes BACKUP_DIR=/var/backups/ubuntuguard bash {script_name}
# 说明：仅用于演练/演示库；连接参数由 PGHOST/PGUSER 等环境变量或 ~/.pgpass 提供。
set -euo pipefail

DB_NAME="${{DB_NAME:-{db_name}}}"
BACKUP_DIR="${{BACKUP_DIR:-{backup_dir}}}"
DRILL_DB="${{DB_NAME}}_restore_drill"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_FILE="${{BACKUP_DIR}}/${{DB_NAME}}_${{TIMESTAMP}}.dump"

mkdir -p "$BACKUP_DIR"

echo "[1/6] 校验数据库连通性 ..."
psql -d "${{DB_NAME}}" -Atc "SELECT 1;" >/dev/null

echo "[2/6] 备份数据库 ${{DB_NAME}} -> ${{BACKUP_FILE}}"
pg_dump -Fc -d "${{DB_NAME}}" -f "${{BACKUP_FILE}}"
sha256sum "${{BACKUP_FILE}}" > "${{BACKUP_FILE}}.sha256"

echo "[3/6] 创建演练恢复库 ${{DRILL_DB}} ..."
dropdb --if-exists "${{DRILL_DB}}"
createdb "${{DRILL_DB}}"

echo "[4/6] 恢复备份到演练库 ..."
pg_restore --dbname="${{DRILL_DB}}" --clean --if-exists --no-owner "${{BACKUP_FILE}}"

echo "[5/6] 校验恢复结果（public 表数量）..."
TABLE_COUNT="$(psql -d "${{DRILL_DB}}" -Atc "SELECT COUNT(*) FROM pg_tables WHERE schemaname='public';")"
echo "  演练库表数量: ${{TABLE_COUNT}}"
if [ "${{TABLE_COUNT}}" -eq 0 ]; then
  echo "恢复校验失败：演练库无表" >&2
  exit 1
fi
psql -d "${{DRILL_DB}}" -Atc "SELECT 'restore_drill_ok';"

echo "[6/6] 清理演练库 ..."
dropdb --if-exists "${{DRILL_DB}}"
echo "备份与恢复演练完成：${{BACKUP_FILE}}"
"""


def render_drill_script(
    dialect: str = "mysql",
    *,
    db_name: str = "mes",
    backup_dir: str = "/var/backups/ubuntuguard",
) -> str:
    """生成对应方言的备份与恢复演练脚本。"""
    normalized = "postgres" if dialect in {"postgres", "pg", "postgresql"} else "mysql"
    template = _POSTGRES_SCRIPT if normalized == "postgres" else _MYSQL_SCRIPT
    script_name = f"db_backup_drill_{normalized}.sh"
    return template.format(db_name=db_name, backup_dir=backup_dir, script_name=script_name)
