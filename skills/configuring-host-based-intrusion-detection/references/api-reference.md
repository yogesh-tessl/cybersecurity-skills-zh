# 基于主机的入侵检测 — API 参考

## 库

| 库 | 安装方式 | 用途 |
|----|----------|------|
| requests | `pip install requests` | Wazuh REST API 客户端 |
| osquery | 二进制安装 | 基于 SQL 的主机检查 |
| hashlib | 标准库 | 文件完整性哈希计算 |

## Wazuh API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| POST | `/security/user/authenticate` | 获取 JWT 令牌 |
| GET | `/agents` | 列出受管代理 |
| GET | `/agents/{id}` | 代理详情 |
| GET | `/sca/{agent_id}` | 安全配置评估结果 |
| GET | `/rootcheck/{agent_id}` | Rootkit 检查结果 |
| GET | `/alerts` | 查询安全告警 |
| GET | `/rules` | 列出检测规则 |

## 关键 osquery 数据表

| 数据表 | 描述 |
|--------|------|
| `processes` | 运行中的进程（用户、路径、命令行） |
| `listening_ports` | 开放的网络端口及绑定进程 |
| `users` | 系统用户账号 |
| `file` | 文件元数据和哈希值 |
| `suid_bin` | SUID/SGID 二进制文件 |
| `crontab` | 计划的 cron 任务 |

## OSSEC 规则 ID

| 规则 ID 范围 | 类别 |
|-------------|------|
| 500-599 | 文件完整性监控 |
| 5700-5799 | SSH 认证 |
| 18100-18199 | Linux 审计事件 |
| 31100-31199 | Web 攻击检测 |

## 外部参考资料

- [Wazuh API 参考文档](https://documentation.wazuh.com/current/user-manual/api/reference.html)
- [osquery Schema](https://osquery.io/schema/)
- [OSSEC 规则语法](https://www.ossec.net/docs/syntax/head_rules.html)
