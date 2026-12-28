# UbuntuGuard → Fab 主机与数据库合规审计（改造说明）

**分支**：`fab-dbaudit`（从 main 拉出，主干不动）
**改造目标**：在现有 40 条 CIS 基线审计 CLI 上扩展数据库审计能力。

## 现有骨架（沿用）

- Python CLI（pyproject.toml + Makefile）、40 条 Ubuntu 22.04/24.04 CIS 基线审计、可逆加固
- 完整文档：ARCHITECTURE / DECISIONS / ROADMAP / RISK_REGISTER / TEST_REPORT

## 改造点（M5，已完成）

新增独立子包 `src/ubuntuguard/dbaudit/` 与 CLI 子命令 `ubuntuguard dbaudit`：

- [x] **MySQL 账号权限审计**（`rules.audit_mysql_accounts`）
  - `DB-MYSQL-ROOT-REMOTE`：root 允许非本机登录（HIGH）
  - `DB-MYSQL-EMPTY-PASSWORD`：账号未设置密码且未锁定（CRITICAL）
  - `DB-MYSQL-ANON-ACCOUNT`：匿名账号（HIGH）
  - `DB-MYSQL-GRANT-OPTION`：拥有 GRANT OPTION（MEDIUM）
  - `DB-MYSQL-WILDCARD-PRIVILEGE`：`%` 通配主机开放高权限（HIGH）
- [x] **PostgreSQL 账号权限审计**（`rules.audit_postgres_accounts`）
  - `DB-PG-SUPERUSER`：非默认 postgres 之外的超级用户（HIGH）
  - `DB-PG-CREATE-ROLE` / `DB-PG-CREATE-DB`：普通角色具备建角色/建库权限（MEDIUM）
  - `DB-PG-NO-PASSWORD`：登录角色未设密码（HIGH）
  - `DB-PG-TRUST-HBA`：`pg_hba.conf` 存在 `trust` 认证（HIGH）
- [x] **备份与恢复演练脚本**（`dbaudit drill` → `dbaudit/drill.py`）
  - MySQL：`mysqldump --single-transaction | gzip` + sha256 + 演练库恢复 + 表数量校验 + 清理
  - PostgreSQL：`pg_dump -Fc` + sha256 + `createdb`/`pg_restore` 到演练库 + `pg_tables` 校验 + 清理
  - 示例产物：`examples/db-backup-drill-mysql.sh`、`examples/db-backup-drill-postgres.sh`
- [x] **慢查询 / 连接数 / 锁巡检**（`rules.audit_db_health`）
  - `DB-HEALTH-CONNECTIONS-HIGH`：连接使用率 ≥75% MEDIUM / ≥90% HIGH
  - `DB-HEALTH-SLOW-QUERY`：超阈值（默认 2s）慢查询，≥30s HIGH
  - `DB-HEALTH-LOCK-WAIT`：锁等待，≥30s HIGH
  - `DB-HEALTH-LONG-TRANSACTION`：长事务，≥60s MEDIUM / ≥300s HIGH
  - 备份合规：`DB-BACKUP-MISSING`（未启用备份 HIGH）、`DB-BACKUP-STALE`（超 1 天 MEDIUM）、`DB-BACKUP-DRILL-MISSING`（超 90 天未演练 MEDIUM）
- [x] **等保 2.0 检查报告导出**（`dbaudit report` → `dbaudit/report.py`）
  - 按等保控制项 8.1.4.1 身份鉴别 / 8.1.4.2 访问控制 / 8.1.4.3 安全审计与运维巡检 / 8.1.4.4 数据备份恢复 归类
  - 综合评分（critical 20 / high 10 / medium 5 / low 2）与结论（符合 / 基本符合 / 不符合）
  - 支持 markdown / html / json 输出；HTML 对证据内容做转义
  - 示例产物：`examples/dengbao-report-demo.html`、`examples/dengbao-report-demo.md`

## CLI 用法

```bash
# 1. 账号权限 + 健康巡检审计（内置 mysql/postgres 模拟快照，或 --input 传入快照 JSON）
ubuntuguard dbaudit audit --sample mysql
ubuntuguard --json dbaudit audit --sample postgres --fail-on high
ubuntuguard dbaudit audit --input snapshot.json

# 2. 生成备份与恢复演练脚本
ubuntuguard dbaudit drill --dialect mysql --db-name mes --out scripts/db_backup_drill_mysql.sh
ubuntuguard dbaudit drill --dialect postgres --db-name mes --out scripts/db_backup_drill_postgres.sh

# 3. 导出等保检查报告
ubuntuguard dbaudit report --sample mysql --format html --out dengbao-report.html
ubuntuguard dbaudit report --input snapshot.json --format markdown --out dengbao-report.md
```

快照 JSON 字段：`dialect`（mysql/postgres）、`hostname`、`accounts`（`user`/`role`、`host`、`password_set`、`privileges`、`grant_option`、`locked`、`is_superuser`、`can_create_role`、`can_create_db`）、`pg_hba`、`health`（`max_connections`、`current_connections`、`slow_queries`、`lock_waits`、`long_transactions`）、`backup`（`enabled`、`last_backup_at`、`last_restore_drill_at`、`schedule`）。

## 测试

`pytest tests/unit/test_db_audit.py -q` → 12 passed；全量 `pytest tests -q` → 186 passed。

## 文档

- 架构设计（dbaudit 模块图、审计流水线、规则与等保控制项映射、演练流程、快照 Schema）：[docs/DB_AUDIT_ARCHITECTURE.md](./docs/DB_AUDIT_ARCHITECTURE.md)
- 合规运维 SOP（快照准备、审计执行、账号整改、健康巡检处置、备份恢复演练、等保报告闭环）：[docs/DB_AUDIT_SOP.md](./docs/DB_AUDIT_SOP.md)

## 命中 JD

「数据库账号权限管理与安全审计、备份恢复演练、配合等保合规」。

## 底线声明

审计对象为本地测试库或离线快照中的模拟样例数据，不连接任何生产数据库；等保报告为技术自查参考，非官方测评结论。
