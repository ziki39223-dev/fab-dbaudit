# UbuntuGuard 数据库合规审计（fab-dbaudit 分支）— 架构设计

> 在 UbuntuGuard 既有 40 条 CIS 基线审计与可逆加固 CLI 之上，新增 `dbaudit` 子包与 `ubuntuguard dbaudit` 子命令。
> 审计对象为本地测试库或离线快照中的**模拟样例数据**，不连接生产数据库；等保报告为技术自查参考，非官方测评结论。

## 1. 与 UbuntuGuard 主体的关系

```mermaid
flowchart LR
    CLI["ubuntuguard CLI<br/>cli/main.py + cli/commands.py"] --> CMD["commands.cmd_dbaudit"]
    CLI --> BASE["既有能力<br/>collect / audit / detect / monitor / backup / report / harden / web"]

    subgraph PKG["src/ubuntuguard/dbaudit/"]
        LOADER["loader.py<br/>快照 JSON 解析 / 内置模拟样例"]
        MODELS["models.py<br/>DbSnapshot / DbAccount / DbHealth / BackupInfo"]
        RULES["rules.py<br/>账号权限 / 健康巡检 / 备份恢复规则"]
        ENGINE["engine.py<br/>run_db_audit / DbAuditResult"]
        REPORT["report.py<br/>文本渲染 + 等保 2.0 报告"]
        DRILL["drill.py<br/>备份与恢复演练脚本生成"]
    end

    CMD --> LOADER
    CMD --> ENGINE
    CMD --> REPORT
    CMD --> DRILL
    LOADER --> MODELS
    RULES --> MODELS
    ENGINE --> RULES
    REPORT --> ENGINE
    RULES -- "复用 Finding / Severity" --> CORE["models.py（根）"]
```

- 不修改既有基线规则、加固动作与 CLI 契约；仅新增子命令 `dbaudit`（`audit` / `drill` / `report` 三个动作）。
- 复用 `ubuntuguard.models.Finding` 与 `Severity`，`--fail-on` 复用 `security.baseline.meets_threshold` 与退出码 `ExitCode.AUDIT_FINDINGS = 4`。
- 不引入新第三方依赖（仍仅依赖 PyYAML）。

## 2. 模块职责

| 文件 | 职责 |
|---|---|
| `dbaudit/models.py` | 不可变数据模型：`DbAccount`（user/role、host、password_set、privileges、grant_option、locked、is_superuser、can_create_role、can_create_db、conn_limit）、`SlowQuery`、`LockWait`、`LongTransaction`、`DbHealth`、`BackupInfo`、`DbSnapshot` |
| `dbaudit/loader.py` | `snapshot_from_dict`（字段缺失时安全默认）、`load_snapshot(path)`、`load_sample_snapshot(dialect)`；内置 `mysql` / `postgres` 两套模拟样例（`simulated=true`） |
| `dbaudit/rules.py` | 纯函数规则：`audit_mysql_accounts`、`audit_postgres_accounts`、`audit_db_health`、`audit_backup` |
| `dbaudit/engine.py` | `run_db_audit(snapshot, now=None, slow_query_threshold_sec=2.0)` 汇总规则；`result_to_dict` 序列化；`by_severity` 统计 |
| `dbaudit/drill.py` | `render_drill_script(dialect, db_name, backup_dir)` 生成 bash 演练脚本（MySQL / PostgreSQL） |
| `dbaudit/report.py` | `render_audit_text`、`build_dengbao_report`、`render_dengbao_markdown`、`render_dengbao_html`（HTML 转义证据，防注入） |
| `dbaudit/__init__.py` | 对外导出 |
| `cli/main.py` + `cli/commands.py` | 解析 `dbaudit audit/drill/report` 参数并调用上述函数；控制退出码 |

## 3. 审计流水线

```mermaid
flowchart TD
    A["输入：快照 JSON 文件 --input<br/>或内置模拟样例 --sample mysql/postgres"] --> B["loader.snapshot_from_dict<br/>解析 accounts / pg_hba / health / backup"]
    B --> C["engine.run_db_audit"]
    C --> D1{"dialect = postgres?"}
    D1 -- 否 --> R1["audit_mysql_accounts<br/>5 类规则"]
    D1 -- 是 --> R2["audit_postgres_accounts<br/>+ pg_hba 规则"]
    D1 -- 是 --> R3["audit_postgres_accounts"]
    R1 --> E["audit_db_health<br/>连接数 / 慢查询 / 锁等待 / 长事务"]
    R3 --> E
    E --> F["audit_backup<br/>备份策略 / 备份新鲜度 / 90 天恢复演练"]
    F --> G["DbAuditResult<br/>findings + by_severity + accounts_checked"]
    G --> H{"CLI 动作"}
    H -- "audit" --> T["render_audit_text / JSON<br/>可选 --fail-on → 退出码 4"]
    H -- "report" --> REP["build_dengbao_report<br/>按控制项归类 + 评分 + 结论"]
    REP --> OUT["markdown / html / json 输出或落盘"]
```

## 4. 规则清单与等保控制项映射

### 4.1 账号权限审计

| 规则 ID | 适用 | 触发条件 | 级别 | 等保控制项 |
|---|---|---|---|---|
| `DB-MYSQL-ROOT-REMOTE` | MySQL | `root` 的 host 不属于 `localhost / 127.0.0.1 / ::1` | HIGH | 8.1.4.2 访问控制 |
| `DB-MYSQL-EMPTY-PASSWORD` | MySQL | `password_set=false` 且未锁定 | CRITICAL | 8.1.4.1 身份鉴别 |
| `DB-MYSQL-ANON-ACCOUNT` | MySQL | 用户名称为空或 `anonymous` | HIGH | 8.1.4.1 身份鉴别 |
| `DB-MYSQL-GRANT-OPTION` | MySQL | 账号带 `grant_option=true` | MEDIUM | 8.1.4.2 访问控制 |
| `DB-MYSQL-WILDCARD-PRIVILEGE` | MySQL | `host=%` 且权限包含 `ALL PRIVILEGES / SUPER / GRANT OPTION / CREATE USER / FILE / SHUTDOWN / PROCESS / REPLICATION …` | HIGH | 8.1.4.2 访问控制 |
| `DB-PG-SUPERUSER` | PostgreSQL | `is_superuser=true` 且角色不是默认 `postgres` | HIGH | 8.1.4.2 访问控制 |
| `DB-PG-CREATE-ROLE` | PostgreSQL | 非超级用户但 `can_create_role=true` | MEDIUM | 8.1.4.2 访问控制 |
| `DB-PG-CREATE-DB` | PostgreSQL | 非超级用户但 `can_create_db=true` | MEDIUM | 8.1.4.2 访问控制 |
| `DB-PG-NO-PASSWORD` | PostgreSQL | 非超级用户、未锁定且 `password_set=false` | HIGH | 8.1.4.1 身份鉴别 |
| `DB-PG-TRUST-HBA` | PostgreSQL | `pg_hba` 规则 `database=all`、`user=all` 且认证方式为 `trust` | HIGH | 8.1.4.1 身份鉴别 |

### 4.2 健康巡检与备份恢复

| 规则 ID | 触发条件 | 级别 |
|---|---|---|
| `DB-HEALTH-CONNECTIONS-HIGH` | `current_connections / max_connections ≥ 75%`（≥ 90% 升为 HIGH） | MEDIUM / HIGH |
| `DB-HEALTH-SLOW-QUERY` | 慢查询 `duration_sec ≥ slow_query_threshold_sec`（默认 2s；≥ 30s 升为 HIGH） | MEDIUM / HIGH |
| `DB-HEALTH-LOCK-WAIT` | 存在锁等待（`wait_sec ≥ 30` 为 HIGH，否则 MEDIUM） | MEDIUM / HIGH |
| `DB-HEALTH-LONG-TRANSACTION` | 长事务 `duration_sec ≥ 10`（≥ 60s MEDIUM，≥ 300s HIGH，10–60s LOW） | LOW / MEDIUM / HIGH |
| `DB-BACKUP-MISSING` | `backup.enabled=false` | HIGH |
| `DB-BACKUP-STALE` | 最近备份为空或距今 > 1 天 | MEDIUM |
| `DB-BACKUP-DRILL-MISSING` | 最近恢复演练为空或距今 > 90 天 | MEDIUM |

健康类规则归类到等保控制项 `8.1.4.3 安全审计与运维巡检`，备份类归类到 `8.1.4.4 数据备份恢复`。

## 5. 等保 2.0 报告生成与评分

```mermaid
flowchart LR
    A["DbAuditResult.findings"] --> B["按规则 ID 前缀/集合映射控制项<br/>8.1.4.1 身份鉴别<br/>8.1.4.2 访问控制<br/>8.1.4.3 安全审计与运维巡检<br/>8.1.4.4 数据备份恢复"]
    B --> C["每个控制项：符合 / 不符合 + findings 明细"]
    A --> D["扣分：critical 20 / high 10 / medium 5 / low 2"]
    D --> E["score = max(0, 100 - 扣分)"]
    E --> F["grade：≥90 符合；≥70 基本符合；否则 不符合"]
    C --> G["build_dengbao_report 字典"]
    F --> G
    G --> H["Markdown / HTML（证据转义）/ JSON"]
```

Markdown 报告包含：总体结论（得分/等级/严重级别统计表）→ 等保控制项检查结果表 → 问题明细与整改建议 → 模拟数据声明。

## 6. 备份与恢复演练脚本流程

```mermaid
flowchart TD
    A["ubuntuguard dbaudit drill --dialect mysql|postgres<br/>--db-name mes --backup-dir /var/backups/ubuntuguard --out script.sh"] --> B["render_drill_script 生成 bash 脚本"]
    B --> C["[1/6] 校验数据库连通性"]
    C --> D["[2/6] 备份：mysqldump|gzip 或 pg_dump -Fc<br/>生成 .sha256 校验文件"]
    D --> E["[3/6] 创建演练库 {db}_restore_drill"]
    E --> F["[4/6] 恢复备份到演练库<br/>gunzip|mysql 或 pg_restore"]
    F --> G{"[5/6] 表数量 > 0 ?"}
    G -- 否 --> H["输出恢复校验失败，退出码非 0（set -e）"]
    G -- 是 --> I["输出 restore_drill_ok"]
    I --> J["[6/6] 清理演练库"]
    J --> K["打印备份文件路径，演练完成"]
```

脚本特性：`set -euo pipefail`；连接参数由 `~/.my.cnf` / 环境变量 / `~/.pgpass` 提供，**脚本内不写口令**；默认只面向演练库，不触碰生产库之外的实例。

## 7. 快照 JSON Schema

```json
{
  "dialect": "mysql",
  "hostname": "db-mes-01",
  "simulated": true,
  "accounts": [
    {
      "user": "root",
      "host": "%",
      "password_set": true,
      "privileges": ["ALL PRIVILEGES", "GRANT OPTION"],
      "grant_option": true,
      "locked": false,
      "is_superuser": false,
      "can_create_role": false,
      "can_create_db": false
    }
  ],
  "pg_hba": ["host all all 0.0.0.0/0 trust"],
  "health": {
    "max_connections": 500,
    "current_connections": 430,
    "active_connections": 180,
    "slow_queries": [{"sql": "SELECT ...", "duration_sec": 12.5, "user": "report", "db": "mes"}],
    "lock_waits": [{"waiting_pid": 1024, "blocking_pid": 998, "wait_sec": 35.0, "relation": "lot_record"}],
    "long_transactions": [{"pid": 998, "duration_sec": 120.0, "user": "app_mes", "state": "RUNNING"}]
  },
  "backup": {
    "enabled": true,
    "last_backup_at": "2026-12-20T02:00:00+00:00",
    "last_restore_drill_at": "2026-06-01T02:00:00+00:00",
    "schedule": "daily 02:00"
  }
}
```

PostgreSQL 快照可用 `role` 代替 `user`，`dialect` 支持 `postgres` / `postgresql` / `pg`（自动归一化为 `postgres`）。

## 8. CLI 与退出码

| 命令 | 说明 |
|---|---|
| `ubuntuguard dbaudit audit --sample mysql` | 使用内置模拟快照执行审计（文本输出） |
| `ubuntuguard --json dbaudit audit --sample postgres --fail-on high` | JSON 输出；存在 ≥ high 级别问题时返回退出码 4 |
| `ubuntuguard dbaudit audit --input snapshot.json` | 审计自定义快照 |
| `ubuntuguard dbaudit drill --dialect postgres --out scripts/drill.sh` | 生成演练脚本（`--db-name`、`--backup-dir` 可选） |
| `ubuntuguard dbaudit report --sample mysql --format html --out report.html` | 导出等保报告（`markdown` / `html` / `json`） |
| `ubuntuguard dbaudit` | 缺少子动作 → `ExitCode.USAGE = 2` |

退出码：`0 OK`；`2 USAGE`；`4 AUDIT_FINDINGS`（仅 `--fail-on` 命中时）。

## 9. 测试与示例产物

- `tests/unit/test_db_audit.py`：12 个测试，覆盖 MySQL/PostgreSQL 账号规则、健康规则与正常静默、备份规则（缺失/过期/新鲜）、内置样例、快照容错解析、等保 Markdown/HTML 内容与 XSS 转义、演练脚本关键命令、CLI audit/drill/report/自定义输入/退出码/缺少动作。
- 全量回归：`pytest tests -q` → **186 passed**。
- 示例产物：
  - `examples/db-backup-drill-mysql.sh`、`examples/db-backup-drill-postgres.sh`
  - `examples/dengbao-report-demo.html`、`examples/dengbao-report-demo.md`

## 10. 相关文档

- 改造说明：[FAB-REFACTOR.md](../FAB-REFACTOR.md)
- 数据库合规审计 SOP：[DB_AUDIT_SOP.md](./DB_AUDIT_SOP.md)
- 原项目架构：[ARCHITECTURE.md](../ARCHITECTURE.md)
- 作品集总览：[../../docs/OVERVIEW.md](../../docs/OVERVIEW.md)
