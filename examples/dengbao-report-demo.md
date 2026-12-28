# Fab 主机与数据库合规检查报告

- 依据标准：GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求（等保 2.0）
- 审计对象：pg-mes-01 (simulated)（postgres）
- 生成时间：2026-12-28T07:48:18+00:00
- 快照类型：离线模拟快照

## 一、总体结论

- 综合得分：**50/100**（不符合）
- 账号审计数量：4
- 发现问题总数：6

| 严重级别 | 数量 |
|---|---|
| critical | 0 |
| high | 4 |
| medium | 2 |
| low | 0 |
| info | 0 |

## 二、等保控制项检查结果

| 控制项 | 要求 | 结论 | 问题数 |
|---|---|---|---|
| 8.1.4.1 身份鉴别 | 对登录数据库的用户进行身份标识和鉴别，启用强口令与加密认证。 | 不符合 | 2 |
| 8.1.4.2 访问控制 | 按最小权限原则分配账号权限，限制远程访问、匿名账号与通配主机授权。 | 不符合 | 2 |
| 8.1.4.3 安全审计与运维巡检 | 对慢查询、连接数、锁等待与长事务进行巡检和审计，保障业务稳定。 | 不符合 | 1 |
| 8.1.4.4 数据备份恢复 | 定期备份数据库，并在演练环境验证备份可恢复性（恢复演练）。 | 不符合 | 1 |

## 三、问题明细与整改建议

### 1. [HIGH] PostgreSQL 存在非默认超级用户：ops_admin

- 规则编号：DB-PG-SUPERUSER（等保控制项 8.1.4.2）
- 证据：{"is_superuser": true, "role": "ops_admin"}
- 整改建议：撤销 SUPERUSER，保留单一大权限账号并用 RBAC 角色授权。
- 参考：CIS PostgreSQL Benchmark 角色与认证, 等保 2.0 8.1.4.1 身份鉴别

### 2. [MEDIUM] PostgreSQL 角色可创建数据库：app_mes

- 规则编号：DB-PG-CREATE-DB（等保控制项 8.1.4.2）
- 证据：{"can_create_db": true, "role": "app_mes"}
- 整改建议：ALTER ROLE ... NOCREATEDB，建库操作走 DBA 流程。
- 参考：CIS PostgreSQL Benchmark 角色与认证, 等保 2.0 8.1.4.1 身份鉴别

### 3. [HIGH] PostgreSQL 登录角色未设置密码：readonly

- 规则编号：DB-PG-NO-PASSWORD（等保控制项 8.1.4.1）
- 证据：{"password_set": false, "role": "readonly"}
- 整改建议：为角色设置强密码，或撤销 LOGIN/锁定账号。
- 参考：CIS PostgreSQL Benchmark 角色与认证, 等保 2.0 8.1.4.1 身份鉴别

### 4. [HIGH] PostgreSQL pg_hba.conf 存在 trust 认证规则

- 规则编号：DB-PG-TRUST-HBA（等保控制项 8.1.4.1）
- 证据：{"database": "all", "method": "trust", "rule": "host all all 0.0.0.0/0 trust", "user": "all"}
- 整改建议：将 trust 改为 scram-sha-256（本地可保留 peer），并限制来源网段。
- 参考：CIS PostgreSQL Benchmark 角色与认证, 等保 2.0 8.1.4.1 身份鉴别

### 5. [MEDIUM] 发现慢查询（耗时 6.0s）

- 规则编号：DB-HEALTH-SLOW-QUERY（等保控制项 8.1.4.3）
- 证据：{"db": "mes", "duration_sec": 6.0, "sql": "SELECT * FROM lot_record WHERE comment ILIKE '%timeout%'", "threshold_sec": 2.0, "user": "report"}
- 整改建议：结合 EXPLAIN 分析执行计划、补充索引或拆分大查询，开启慢查询日志持续跟踪。
- 参考：等保 2.0 8.1.4.3 安全审计

### 6. [HIGH] 未配置数据库备份策略

- 规则编号：DB-BACKUP-MISSING（等保控制项 8.1.4.4）
- 证据：{"enabled": false, "hostname": "pg-mes-01 (simulated)"}
- 整改建议：配置每日全量/增量备份、异地/异机留存并校验备份文件完整性。
- 参考：等保 2.0 8.1.4.4 数据备份恢复

## 四、说明

> 本报告基于数据库审计快照生成；样例快照为模拟数据，仅用于演示与自测，不代表真实生产数据库审计结果。
