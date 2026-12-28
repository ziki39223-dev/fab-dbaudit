#!/usr/bin/env bash
# UbuntuGuard 数据库备份与恢复演练脚本（PostgreSQL）
# 用法：DB_NAME=mes BACKUP_DIR=/var/backups/ubuntuguard bash db_backup_drill_postgres.sh
# 说明：仅用于演练/演示库；连接参数由 PGHOST/PGUSER 等环境变量或 ~/.pgpass 提供。
set -euo pipefail

DB_NAME="${DB_NAME:-mes}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/ubuntuguard}"
DRILL_DB="${DB_NAME}_restore_drill"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_FILE="${BACKUP_DIR}/${DB_NAME}_${TIMESTAMP}.dump"

mkdir -p "$BACKUP_DIR"

echo "[1/6] 校验数据库连通性 ..."
psql -d "${DB_NAME}" -Atc "SELECT 1;" >/dev/null

echo "[2/6] 备份数据库 ${DB_NAME} -> ${BACKUP_FILE}"
pg_dump -Fc -d "${DB_NAME}" -f "${BACKUP_FILE}"
sha256sum "${BACKUP_FILE}" > "${BACKUP_FILE}.sha256"

echo "[3/6] 创建演练恢复库 ${DRILL_DB} ..."
dropdb --if-exists "${DRILL_DB}"
createdb "${DRILL_DB}"

echo "[4/6] 恢复备份到演练库 ..."
pg_restore --dbname="${DRILL_DB}" --clean --if-exists --no-owner "${BACKUP_FILE}"

echo "[5/6] 校验恢复结果（public 表数量）..."
TABLE_COUNT="$(psql -d "${DRILL_DB}" -Atc "SELECT COUNT(*) FROM pg_tables WHERE schemaname='public';")"
echo "  演练库表数量: ${TABLE_COUNT}"
if [ "${TABLE_COUNT}" -eq 0 ]; then
  echo "恢复校验失败：演练库无表" >&2
  exit 1
fi
psql -d "${DRILL_DB}" -Atc "SELECT 'restore_drill_ok';"

echo "[6/6] 清理演练库 ..."
dropdb --if-exists "${DRILL_DB}"
echo "备份与恢复演练完成：${BACKUP_FILE}"
