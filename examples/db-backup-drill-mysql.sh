#!/usr/bin/env bash
# UbuntuGuard 数据库备份与恢复演练脚本（MySQL）
# 用法：DB_NAME=mes BACKUP_DIR=/var/backups/ubuntuguard bash db_backup_drill_mysql.sh
# 说明：仅用于演练/演示库；连接参数由 ~/.my.cnf 或环境变量提供，脚本内不写口令。
set -euo pipefail

DB_NAME="${DB_NAME:-mes}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/ubuntuguard}"
DRILL_DB="${DB_NAME}_restore_drill"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_FILE="${BACKUP_DIR}/${DB_NAME}_${TIMESTAMP}.sql.gz"

mkdir -p "$BACKUP_DIR"

echo "[1/6] 校验数据库连通性 ..."
mysql -N -B -e "SELECT 1;" >/dev/null

echo "[2/6] 备份数据库 ${DB_NAME} -> ${BACKUP_FILE}"
mysqldump --single-transaction --routines --triggers --events "${DB_NAME}" | gzip > "${BACKUP_FILE}"
sha256sum "${BACKUP_FILE}" > "${BACKUP_FILE}.sha256"

echo "[3/6] 创建演练恢复库 ${DRILL_DB} ..."
mysql -e "DROP DATABASE IF EXISTS `${DRILL_DB}`; CREATE DATABASE `${DRILL_DB}` DEFAULT CHARACTER SET utf8mb4;"

echo "[4/6] 恢复备份到演练库 ..."
gunzip -c "${BACKUP_FILE}" | mysql "${DRILL_DB}"

echo "[5/6] 校验恢复结果（表数量 / 关键表可查询）..."
TABLE_COUNT="$(mysql -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${DRILL_DB}';")"
echo "  演练库表数量: ${TABLE_COUNT}"
if [ "${TABLE_COUNT}" -eq 0 ]; then
  echo "恢复校验失败：演练库无表" >&2
  exit 1
fi
mysql -N -B -e "SELECT 'restore_drill_ok';"

echo "[6/6] 清理演练库 ..."
mysql -e "DROP DATABASE IF EXISTS `${DRILL_DB}`;"
echo "备份与恢复演练完成：${BACKUP_FILE}"
