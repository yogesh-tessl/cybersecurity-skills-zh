# 标准与参考资料 - 可疑计划任务

## MITRE ATT&CK 参考
| 技术编号 | 名称 | 用途 |
|-----------|------|-------|
| T1053.005 | Scheduled Task | 主要持久化/执行技术 |
| T1053.003 | Cron（Linux） | Linux 计划执行 |
| T1078 | Valid Accounts | 以合法账户运行的任务 |

## Windows 事件 ID
| 事件 ID | 来源 | 描述 |
|----------|--------|-------------|
| 4698 | Security | 已创建计划任务 |
| 4699 | Security | 已删除计划任务 |
| 4700 | Security | 已启用计划任务 |
| 4701 | Security | 已禁用计划任务 |
| 4702 | Security | 已更新计划任务 |
| 106 | TaskScheduler/Operational | 已注册任务 |
| 200 | TaskScheduler/Operational | 操作已启动 |
| 201 | TaskScheduler/Operational | 操作已完成 |

## 可疑任务指标
| 指标 | 描述 |
|-----------|-------------|
| 用户可写路径 | 操作从 TEMP、AppData、Downloads 执行 |
| 编码命令 | 参数中含 Base64 或 -EncodedCommand |
| 脚本解释器 | 操作使用 PowerShell、cmd、wscript、cscript |
| 短间隔触发器 | 每 1-5 分钟触发一次的任务 |
| 系统启动触发器 | 开机时运行的任务（持久化） |
| 远程创建 | 从远程系统创建的任务 |
| 名称仿冒 | 任务名称与合法 Windows 任务相似 |
| 隐藏安全描述符 | 修改了安全描述符（SD）以隐藏任务 |
