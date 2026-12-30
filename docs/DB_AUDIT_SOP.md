# UbuntuGuard 数据库合规审计 SOP（MySQL / PostgreSQL）

> 适用对象：DBA / 系统运维 / 安全合规对接人。
> 本 SOP 基于 `ubuntuguard dbaudit` 离线快照审计与演练脚本生成能力；样例快照为**模拟数据**，不连接生产数据库。等保报告为技术自查参考，非官方测评结论。

## 0. 前置条件

| 项 | 说明 |
|---|---|
| 运行方式 | 在 UbuntuGuard 仓库根目录执行，或安装后使用 `ubuntuguard` 命令；Windows 下可用 `python -m ubuntuguard`（需 `PYTHONPATH=src` 或已 `pip install -e .`） |
| 依赖 | Python ≥ 3.10、PyYAML；执行演练脚本或 `dbaudit collect` 的机器需有 `mysqldump`/`mysql` 或 `pg_dump`/`pg_restore`/`psql` |
| 快照来源 | `ubuntuguard dbaudit collect` 只读采集（授权测试/预发库）、离线 JSON 快照（手工/巡检整理），或 `--sample mysql|postgres` 内置模拟样例（演示/自测） |
| 安全边界 | 采集器通过本机 CLI 执行只读查询，口令只从环境变量读取且不写入快照；审计和报告只读快照；整改 SQL 必须在测试库验证并走变更审批后再上生产；演练脚本只针对演练/演示库 |

---

## SOP-01 准备数据库审计快照

### 方式 A：只读采集真实数据库（M6 推荐）

1. 准备只读采集账号（MySQL 需可读 `mysql.user` 与 `sys.innodb_lock_waits`；PostgreSQL 查询 `pg_authid`/`pg_hba_file_rules` 建议使用 `pg_monitor` 或 DBA 只读账号），口令只放环境变量：
   ```bash
   export MYSQL_PWD='<只读账号口令>'
   ubuntuguard dbaudit collect --dialect mysql --host 127.0.0.1 --port 3306 \
     --user audit_ro --hostname db-mes-01 --out snapshot.json

   export PGPASSWORD='<只读账号口令>'
   ubuntuguard dbaudit collect --dialect postgres --host 127.0.0.1 --port 5432 \
     --user audit_ro --database mes --hostname pg-mes-01 \
     --last-backup-at 2026-12-28T02:00:00+00:00 --last-drill-at 2026-12-20T02:00:00+00:00 \
     --out pg-snapshot.json
   ```
   - 也可用 `--password-env CUSTOM_PWD` 指定读取口令的环境变量；
   - 备份/演练时间由外部备份系统提供时通过 `--last-backup-at`、`--last-drill-at`、`--backup-schedule` 补充；不提供则 `backup.enabled=false`，审计会提示 `DB-BACKUP-*`；
   - 产物带 `simulated=false`、`collected_at`；慢查询/锁等待/长事务/`pg_hba` 等可选查询失败不中断采集，记录在 `collection_warnings`（命令输出会打印 warning）。
2. 校验退出码与产物：
   - 退出码 `0` 成功；`8` 本机未安装 `mysql`/`psql` 客户端；`1` 连接或查询失败（检查网络、账号权限、客户端版本，MySQL 锁等待查询依赖 `sys` 库即 MySQL 8.0）。
   - 检查 `snapshot.json` 的 `dialect`、`hostname`、`simulated=false`、账号数量与 `collection_warnings`。
3. 直接进入 SOP-02 审计：`ubuntuguard --json dbaudit audit --input snapshot.json --fail-on high`。

### 方式 B：手工整理离线快照

1. 整理数据库快照 JSON，字段如下（可参考 `docs/DB_AUDIT_ARCHITECTURE.md` 第 7 节完整样例）：
   - `dialect`：`mysql` 或 `postgres`
   - `hostname`：实例标识
   - `accounts`：账号/角色数组
     - MySQL：`user`、`host`、`password_set`、`privileges`、`grant_option`、`locked`
     - PostgreSQL：`role`（或 `user`）、`password_set`、`is_superuser`、`can_create_role`、`can_create_db`、`locked`
   - `pg_hba`：PostgreSQL `pg_hba.conf` 规则字符串数组（非 PostgreSQL 可省略）
   - `health`：`max_connections`、`current_connections`、`active_connections`、`slow_queries[]`、`lock_waits[]`、`long_transactions[]`
   - `config`（可选）：`bind_address`、`local_infile`、`ssl`；缺省字段不参与配置规则判定
   - `backup`：`enabled`、`last_backup_at`、`last_restore_drill_at`、`schedule`
2. 校验要点：
   - `password_set` 真实反映是否已设置口令（空字符串/无口令为 `false`）；
   - `privileges` 使用大写权限名（如 `ALL PRIVILEGES`、`SUPER`、`GRANT OPTION`）；
   - 时间字段建议 ISO 8601（如 `2026-12-20T02:00:00+00:00`），非法格式按缺失处理。
3. 若仅用于演示，可直接使用内置模拟样例：
   ```bash
   ubuntuguard dbaudit audit --sample mysql
   ubuntuguard dbaudit audit --sample postgres
   ```

---

## SOP-02 执行账号权限与健康巡检审计

1. 执行审计：
   ```bash
   # 文本输出（内置模拟样例）
   ubuntuguard dbaudit audit --sample mysql

   # JSON 输出，便于平台集成；--fail-on high 时发现问题返回退出码 4
   ubuntuguard --json dbaudit audit --input snapshot.json --fail-on high

   # 查看退出码（Linux）
   echo $?
   ```
2. 结果解读：
   - 输出包含 `accounts_checked`、`findings` 列表（规则 ID、标题、级别、evidence、remediation、references）；
   - `--fail-on` 级别：`none/low/medium/high/critical`，命中任一 ≥ 该级别的 finding 时退出码为 `4`（`ExitCode.AUDIT_FINDINGS`）。
3. 判定基线：

| 规则 ID | 触发条件 | 默认级别 |
|---|---|---|
| `DB-MYSQL-ROOT-REMOTE` | root 账号 host 非本机 | HIGH |
| `DB-MYSQL-EMPTY-PASSWORD` | 账号未设置密码且未锁定 | CRITICAL |
| `DB-MYSQL-ANON-ACCOUNT` | 存在匿名账号 | HIGH |
| `DB-MYSQL-GRANT-OPTION` | 账号带 GRANT OPTION | MEDIUM |
| `DB-MYSQL-WILDCARD-PRIVILEGE` | `%` 主机开放高权限 | HIGH |
| `DB-PG-SUPERUSER` | 非默认 postgres 的超级用户 | HIGH |
| `DB-PG-CREATE-ROLE` / `DB-PG-CREATE-DB` | 普通角色可建角色/建库 | MEDIUM |
| `DB-PG-NO-PASSWORD` | 登录角色未设密码 | HIGH |
| `DB-PG-TRUST-HBA` | `pg_hba` 存在 `all all ... trust` | HIGH |
| `DB-MYSQL-BIND-WILDCARD` | `config.bind_address` 为通配地址（0.0.0.0 / :: / *） | HIGH |
| `DB-MYSQL-LOCAL-INFILE` | `config.local_infile=true` | MEDIUM |
| `DB-PG-SSL-OFF` | `config.ssl=false` | MEDIUM |
| `DB-HEALTH-CONNECTIONS-HIGH` | 连接使用率 ≥ 75% | MEDIUM（≥ 90% HIGH） |
| `DB-HEALTH-SLOW-QUERY` | 慢查询 ≥ 2s | MEDIUM（≥ 30s HIGH） |
| `DB-HEALTH-LOCK-WAIT` | 存在锁等待 | MEDIUM（≥ 30s HIGH） |
| `DB-HEALTH-LONG-TRANSACTION` | 长事务 ≥ 10s | LOW / MEDIUM（≥ 60s）/ HIGH（≥ 300s） |
| `DB-BACKUP-MISSING` | 未启用备份 | HIGH |
| `DB-BACKUP-STALE` | 最近备份缺失或超过 1 天 | MEDIUM |
| `DB-BACKUP-DRILL-MISSING` | 最近恢复演练缺失或超过 90 天 | MEDIUM |

4. 处置原则：CRITICAL/HIGH 立即建整改单；MEDIUM 纳入本周计划；LOW 记录跟踪。整改后重新执行审计确认 finding 消失。

---

## SOP-03 账号权限问题整改（参考命令，需走变更流程）

> 所有 SQL 仅作整改参考，必须先在测试库验证、备份并在变更窗口执行；不要直接复制到生产。

### MySQL

| 规则 | 整改参考 |
|---|---|
| `DB-MYSQL-ROOT-REMOTE` | 先建运维专用账号，再 `DROP USER 'root'@'%';`（或收缩 host 为运维网段并加防火墙），远程统一经跳板机/SSH 隧道 |
| `DB-MYSQL-EMPTY-PASSWORD` | `ALTER USER 'report'@'%' IDENTIFIED BY '<强口令>';` 或 `DROP USER 'report'@'%';` |
| `DB-MYSQL-ANON-ACCOUNT` | `DROP USER ''@'%';` |
| `DB-MYSQL-GRANT-OPTION` | `REVOKE GRANT OPTION ON *.* FROM 'root'@'%';` |
| `DB-MYSQL-WILDCARD-PRIVILEGE` | 限定来源网段 `RENAME USER 'app_mes'@'%' TO 'app_mes'@'10.10.%';`，回收多余权限 `REVOKE ALL PRIVILEGES, GRANT OPTION FROM ...; GRANT SELECT, INSERT, UPDATE, DELETE ON mes.* TO ...;` |
| `DB-MYSQL-BIND-WILDCARD` | `my.cnf` 设置 `bind-address = 10.10.0.5`（或 `127.0.0.1`），重启后确认 `SHOW GLOBAL VARIABLES LIKE 'bind_address';`，并用防火墙限制 3306 来源 |
| `DB-MYSQL-LOCAL-INFILE` | `SET GLOBAL local_infile = OFF;` 并在 `my.cnf` 固化 `local_infile=OFF`；回收业务账号 `FILE` 权限 |

### PostgreSQL

| 规则 | 整改参考 |
|---|---|
| `DB-PG-SUPERUSER` | `ALTER ROLE ops_admin NOSUPERUSER;`，按 RBAC 拆分职责 |
| `DB-PG-CREATE-ROLE` / `DB-PG-CREATE-DB` | `ALTER ROLE role_mgr NOCREATEROLE;`、`ALTER ROLE app_mes NOCREATEDB;` |
| `DB-PG-NO-PASSWORD` | `ALTER ROLE readonly PASSWORD '<强口令>';` 或 `ALTER ROLE readonly NOLOGIN;` |
| `DB-PG-TRUST-HBA` | 修改 `pg_hba.conf` 对应行 `trust` → `scram-sha-256`（本机保留 `peer`），校验后 `SELECT pg_reload_conf();` |
| `DB-PG-SSL-OFF` | `postgresql.conf` 设置 `ssl = on` 并部署证书，`pg_hba.conf` 远程连接使用 `hostssl`，重载后 `SHOW ssl;` 应为 `on` |

验证闭环：整改完成后重新生成快照 → `ubuntuguard --json dbaudit audit --input snapshot.json --fail-on high` → 退出码应为 `0` 且对应规则不再出现。

---

## SOP-04 慢查询 / 连接数 / 锁等待 / 长事务巡检处置

```mermaid
flowchart TD
    A["审计发现 DB-HEALTH-* 或 DB-BACKUP-*"] --> B{"问题类型"}
    B -- 连接数过高 --> C["检查连接来源与空闲连接<br/>应用连接池/长连接泄漏"]
    B -- 慢查询 --> D["EXPLAIN 执行计划<br/>补索引/改 SQL/开启慢日志"]
    B -- 锁等待 --> E["定位阻塞会话与长事务<br/>评估 kill 或分批提交"]
    B -- 长事务 --> F["设置语句/事务超时<br/>拆分大事务"]
    B -- 备份缺失/过期/未演练 --> G["按 SOP-05 补备份策略并执行恢复演练"]
    C --> H["复采快照 → 重新审计验证"]
    D --> H
    E --> H
    F --> H
    G --> H
```

常用只读排查 SQL：

- MySQL：
  - 连接：`SHOW VARIABLES LIKE 'max_connections';`、`SELECT COUNT(*) FROM information_schema.processlist;`
  - 慢查询/会话：`SHOW FULL PROCESSLIST;`（关注 `Time` 大与 `State=Sending data/Updating`）、`SELECT * FROM performance_schema.events_statements_summary_by_digest ORDER BY avg_timer_wait DESC LIMIT 10;`
  - 长事务/锁：`SELECT trx_id, trx_state, trx_started, trx_mysql_thread_id, trx_query FROM information_schema.innodb_trx ORDER BY trx_started LIMIT 10;`
- PostgreSQL：
  - 会话与耗时：`SELECT pid, usename, state, now() - query_start AS duration, query FROM pg_stat_activity ORDER BY duration DESC NULLS LAST LIMIT 20;`
  - 锁等待：`SELECT * FROM pg_locks WHERE NOT granted;`
  - 连接数：`SELECT count(*) FROM pg_stat_activity;`、`SHOW max_connections;`
  - 长事务/空闲事务：`SELECT pid, state, now() - xact_start AS xact_age FROM pg_stat_activity WHERE xact_start IS NOT NULL;`

阈值复核与调整：慢查询阈值默认 2s（`run_db_audit(..., slow_query_threshold_sec=...)`）；连接数使用率 ≥75% 报 MEDIUM、≥90% 报 HIGH；锁等待/长事务按规则表分级。若业务窗口特征不同，应在变更评审中确认阈值并记录。

---

## SOP-05 数据库备份与恢复演练

1. 生成演练脚本：
   ```bash
   ubuntuguard dbaudit drill --dialect mysql --db-name mes --backup-dir /var/backups/ubuntuguard --out scripts/db_backup_drill_mysql.sh
   ubuntuguard dbaudit drill --dialect postgres --db-name mes --backup-dir /var/backups/ubuntuguard --out scripts/db_backup_drill_postgres.sh
   ```
2. 在演练/测试环境执行（连接参数由 `~/.my.cnf` 或 `PGHOST/PGUSER` 等环境变量提供，脚本不含口令）：
   ```bash
   DB_NAME=mes BACKUP_DIR=/var/backups/ubuntuguard bash scripts/db_backup_drill_mysql.sh
   ```
3. 脚本执行六步：
   1. 校验数据库连通性
   2. 备份并生成 `.sha256`（MySQL：`mysqldump --single-transaction --routines --triggers --events | gzip`；PostgreSQL：`pg_dump -Fc`）
   3. 创建演练库 `{db}_restore_drill`
   4. 恢复备份到演练库（`gunzip -c | mysql` / `pg_restore --clean --if-exists --no-owner`）
   5. 校验表数量 > 0 并输出 `restore_drill_ok`
   6. 清理演练库
4. **通过判据**：
   - 脚本退出码 0；
   - 输出包含 `restore_drill_ok` 与备份文件路径；
   - `.sha256` 校验文件存在；
   - 演练库已清理（`DROP DATABASE` / `dropdb`）。
5. 失败处理：

| 现象 | 原因 | 处置 |
|---|---|---|
| 连接失败 / 认证失败 | `~/.my.cnf`、`~/.pgpass` 或环境变量缺失 | 配置只读/备份账号凭据（不入脚本/仓库） |
| 恢复失败 / 表数量为 0 | 备份文件损坏、`--clean` 冲突、版本差异 | 校验 sha256；检查备份日志与数据库版本；必要时用全新回放实例验证 |
| 磁盘空间不足 | 备份目录空间不足 | 清理历史备份、设置保留策略并告警 |

6. 演练完成后更新快照中的 `backup.last_restore_drill_at`（用于 `DB-BACKUP-DRILL-MISSING` 规则）并归档记录。

**演练记录模板**：

| 时间 | 实例/方言 | 库名 | 备份文件 | 大小 | 恢复耗时 | 表数量校验 | 结论 | 执行人 |
|---|---|---|---|---|---|---|---|---|
| | mysql/postgres | mes | | | | | 通过/失败 | |

---

## SOP-06 等保 2.0 检查报告导出与整改闭环

1. 导出报告：
   ```bash
   # HTML（可打印/归档）
   ubuntuguard dbaudit report --sample mysql --format html --out dengbao-report.html
   # Markdown（便于 Git 归档、评审）
   ubuntuguard dbaudit report --input snapshot.json --format markdown --out dengbao-report.md
   # JSON（平台集成）
   ubuntuguard --json dbaudit report --sample postgres --format json --out dengbao-report.json
   ```
   > 说明：`--json` 在 `report` 动作下仅影响成功提示 JSON；报告内容由 `--format json` 决定。示例产物见 `examples/dengbao-report-demo.html`、`examples/dengbao-report-demo.md`。
2. 报告结构与判读：
   - **总体结论**：综合得分与等级（≥90 符合；70–89 基本符合；<70 不符合），扣分权重 critical 20 / high 10 / medium 5 / low 2；
   - **等保控制项检查结果表**：8.1.4.1 身份鉴别 / 8.1.4.2 访问控制 / 8.1.4.3 安全审计与运维巡检 / 8.1.4.4 数据备份恢复，每项给出符合/不符合与问题数；
   - **问题明细与整改建议**：规则编号、等保控制项、证据（HTML 已转义）、整改建议、参考标准；
   - **声明**：基于快照生成，模拟快照不代表真实生产审计结果。
3. 整改闭环流程：

```mermaid
flowchart LR
    A["导出报告"] --> B["登记问题台账<br/>规则ID/控制项/级别/责任人/期限"]
    B --> C["按 SOP-03/04/05 整改"]
    C --> D["重新采集快照并审计"]
    D --> E{"对应 finding 是否消失?"}
    E -- 否 --> C
    E -- 是 --> F["更新台账为已闭环<br/>重新导出等保报告归档"]
```

4. 台账字段：规则 ID、等保控制项、级别、证据摘要、整改措施、责任人、计划完成时间、验证结果（复审通过/驳回）、复审人。

---

## SOP-07 检查清单与交接

### 每次审计 / 每季度自查清单

- [ ] 快照已明确标注来源（`dbaudit collect` 采集为 `simulated=false`；离线样例为 `true`），`collection_warnings` 为空或已说明
- [ ] `dbaudit audit` 无 CRITICAL / HIGH 未说明项
- [ ] 所有 MySQL / PostgreSQL 账号最小权限，无空密码、无匿名账号、无 `%` 高权限
- [ ] `pg_hba.conf` 无 `all all trust`
- [ ] 数据库配置合规：MySQL `bind_address` 非通配、`local_infile=OFF`；PostgreSQL `ssl=on`（对应规则无 finding）
- [ ] 连接数使用率 < 75%，无 ≥ 30s 锁等待，无 ≥ 300s 长事务，慢查询已优化登记
- [ ] 备份策略启用且最近备份 ≤ 1 天
- [ ] 近 90 天完成过恢复演练，演练记录已归档并回写快照
- [ ] 等保报告已导出并归档，问题台账全部登记、验证闭环

### 交接记录模板

```
日期/班次：        执行人：
审计对象：         （hostname / dialect / simulated）
问题统计：         critical=  high=  medium=  low=
未闭环问题：       （规则ID / 控制项 / 责任人 / 期限）
备份/演练状态：    最近备份=            最近恢复演练=
等保报告：         路径/链接
遗留与升级：
```
