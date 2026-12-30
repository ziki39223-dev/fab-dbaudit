# Fab 主机与数据库合规检查报告

- 依据标准：GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求（等保 2.0）
- 审计对象：db-mes-01 (simulated)（mysql）
- 生成时间：2026-12-30T02:03:08+00:00
- 快照类型：离线模拟快照

## 一、总体结论

- 综合得分：**0/100**（不符合）
- 账号审计数量：4
- 发现问题总数：13

| 严重级别 | 数量 |
|---|---|
| critical | 1 |
| high | 4 |
| medium | 8 |
| low | 0 |
| info | 0 |

## 二、等保控制项检查结果

| 控制项 | 要求 | 结论 | 问题数 |
|---|---|---|---|
| 8.1.4.1 身份鉴别 | 对登录数据库的用户进行身份标识和鉴别，启用强口令与加密认证。 | 不符合 | 1 |
| 8.1.4.2 访问控制 | 按最小权限原则分配账号权限，限制远程访问、匿名账号与通配主机授权。 | 不符合 | 6 |
| 8.1.4.3 安全审计与运维巡检 | 对慢查询、连接数、锁等待与长事务进行巡检和审计，保障业务稳定。 | 不符合 | 4 |
| 8.1.4.4 数据备份恢复 | 定期备份数据库，并在演练环境验证备份可恢复性（恢复演练）。 | 不符合 | 2 |

## 三、问题明细与整改建议

### 1. [HIGH] MySQL root 允许远程登录：root@%

- 规则编号：DB-MYSQL-ROOT-REMOTE（等保控制项 8.1.4.2）
- 证据：{"host": "%", "user": "root"}
- 整改建议：将 root@% 收敛为 root@localhost，远程运维改用普通账号 + 跳板机/SSH 隧道。
- 参考：CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限, 等保 2.0 8.1.4.2 访问控制

### 2. [MEDIUM] MySQL 账号拥有 GRANT OPTION：root@%

- 规则编号：DB-MYSQL-GRANT-OPTION（等保控制项 8.1.4.2）
- 证据：{"host": "%", "user": "root"}
- 整改建议：回收 GRANT OPTION 权限，最小化授权管理面。
- 参考：CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限, 等保 2.0 8.1.4.2 访问控制

### 3. [HIGH] MySQL 账号以通配主机开放高权限：root@%

- 规则编号：DB-MYSQL-WILDCARD-PRIVILEGE（等保控制项 8.1.4.2）
- 证据：{"host": "%", "privileges": ["ALL PRIVILEGES", "GRANT OPTION"], "user": "root"}
- 整改建议：把 host 收敛到应用网段（如 10.10.%），并按最小权限拆分业务账号。
- 参考：CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限, 等保 2.0 8.1.4.2 访问控制

### 4. [MEDIUM] MySQL 账号拥有 GRANT OPTION：root@localhost

- 规则编号：DB-MYSQL-GRANT-OPTION（等保控制项 8.1.4.2）
- 证据：{"host": "localhost", "user": "root"}
- 整改建议：回收 GRANT OPTION 权限，最小化授权管理面。
- 参考：CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限, 等保 2.0 8.1.4.2 访问控制

### 5. [CRITICAL] MySQL 账号未设置密码：report@%

- 规则编号：DB-MYSQL-EMPTY-PASSWORD（等保控制项 8.1.4.1）
- 证据：{"host": "%", "password_set": false, "user": "report"}
- 整改建议：立即为账号设置强密码，或锁定/删除无用账号。
- 参考：CIS MySQL 5.7/8.0 Benchmark 4.x 用户权限, 等保 2.0 8.1.4.2 访问控制

### 6. [HIGH] MySQL 监听地址为通配地址：0.0.0.0

- 规则编号：DB-MYSQL-BIND-WILDCARD（等保控制项 8.1.4.2）
- 证据：{"bind_address": "0.0.0.0"}
- 整改建议：在 my.cnf 设置 bind-address 为业务网段/回环地址（如 10.10.0.5），并用防火墙限制 3306 来源。
- 参考：CIS MySQL 8.0 Benchmark 2.x 网络配置, 等保 2.0 8.1.4.2 访问控制

### 7. [MEDIUM] MySQL 启用了 local_infile

- 规则编号：DB-MYSQL-LOCAL-INFILE（等保控制项 8.1.4.2）
- 证据：{"local_infile": true}
- 整改建议：设置 local_infile=OFF；确需导入时在受控窗口临时开启，并避免授予业务账号 FILE 权限。
- 参考：CIS MySQL 8.0 Benchmark 3.x 安全配置

### 8. [MEDIUM] 数据库连接数使用率过高：86%

- 规则编号：DB-HEALTH-CONNECTIONS-HIGH（等保控制项 8.1.4.3）
- 证据：{"active_connections": 180, "current_connections": 430, "max_connections": 500, "usage_percent": 86.0}
- 整改建议：排查连接泄漏（应用连接池空闲回收、sleep 连接清理），必要时调整 max_connections。
- 参考：等保 2.0 8.1.4.3 安全审计/资源控制

### 9. [MEDIUM] 发现慢查询（耗时 12.5s）

- 规则编号：DB-HEALTH-SLOW-QUERY（等保控制项 8.1.4.3）
- 证据：{"db": "mes", "duration_sec": 12.5, "sql": "SELECT l.lot_no, r.created_at FROM lot l JOIN lot_record r ON r.lot_id = l.id WHERE r.step_code = 'METRO' ORDER BY r.created_at DESC LIMIT 5000", "threshold_sec": 2.0, "user": "report"}
- 整改建议：结合 EXPLAIN 分析执行计划、补充索引或拆分大查询，开启慢查询日志持续跟踪。
- 参考：等保 2.0 8.1.4.3 安全审计

### 10. [HIGH] 发现锁等待（等待 35.0s）

- 规则编号：DB-HEALTH-LOCK-WAIT（等保控制项 8.1.4.3）
- 证据：{"blocking_pid": 998, "relation": "lot_record", "wait_sec": 35.0, "waiting_pid": 1024}
- 整改建议：定位阻塞会话（SHOW PROCESSLIST / pg_stat_activity），确认长事务并评估 kill 或分批提交。
- 参考：等保 2.0 8.1.4.3 安全审计

### 11. [MEDIUM] 发现长事务（持续 120s，PID 998）

- 规则编号：DB-HEALTH-LONG-TRANSACTION（等保控制项 8.1.4.3）
- 证据：{"duration_sec": 120.0, "pid": 998, "state": "RUNNING", "user": "app_mes"}
- 整改建议：拆分大事务、设置语句/事务超时（max_execution_time / idle_in_transaction_session_timeout）。
- 参考：等保 2.0 8.1.4.3 安全审计

### 12. [MEDIUM] 最近一次数据库备份缺失或超过 1 天

- 规则编号：DB-BACKUP-STALE（等保控制项 8.1.4.4）
- 证据：{"last_backup_at": "2026-12-20T02:00:00+00:00", "schedule": "daily 02:00"}
- 整改建议：检查备份定时任务与失败告警，确保备份周期满足 RPO 要求。
- 参考：等保 2.0 8.1.4.4 数据备份恢复

### 13. [MEDIUM] 超过 90 天未执行恢复演练

- 规则编号：DB-BACKUP-DRILL-MISSING（等保控制项 8.1.4.4）
- 证据：{"drill_interval_days": 90, "last_restore_drill_at": "2026-06-01T02:00:00+00:00"}
- 整改建议：使用 ubuntuguard dbaudit drill 生成演练脚本，定期在演练库验证备份可恢复。
- 参考：等保 2.0 8.1.4.4 数据备份恢复

## 四、说明

> 本报告基于数据库审计快照生成；样例快照为模拟数据，仅用于演示与自测，不代表真实生产数据库审计结果。
