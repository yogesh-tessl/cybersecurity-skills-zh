# API 参考：从勒索软件攻击中恢复

## 恢复优先级顺序

| 优先级 | 系统 | 优先恢复原因 |
|--------|------|-------------|
| 1 | 域控制器 | 所有认证依赖 AD |
| 2 | DNS/DHCP | 网络功能基础 |
| 3 | 认证服务（SSO/MFA） | 用户访问入口 |
| 4 | 电子邮件 | 恢复期间通信 |
| 5 | 数据库服务器 | 业务数据存储 |
| 6 | 应用服务器 | 业务运营支撑 |
| 7 | 文件服务器 | 数据访问 |
| 8 | 工作站 | 终端用户设备 |

## KRBTGT 重置流程

| 步骤 | 命令 | 说明 |
|------|------|------|
| 1 | `Reset-KrbtgtPassword` | 第一次重置 |
| 2 | 等待 12 小时 | 等待复制完成 |
| 3 | `Reset-KrbtgtPassword` | 第二次重置 |
| 4 | `dcdiag /v` | 验证 DC 健康状态 |

## 备份验证命令

| 命令 | 描述 |
|------|------|
| `veeamcli verify` | 验证 Veeam 备份完整性 |
| `wbadmin get versions` | 列出 Windows Server 备份版本 |
| `aws s3api head-object` | 检查 S3 备份元数据 |

## 3-2-1-1-0 备份策略

| 组件 | 描述 |
|------|------|
| 3 份副本 | 生产环境 + 2 份备份 |
| 2 种介质类型 | 磁盘 + 磁带/云 |
| 1 份异地 | 地理位置隔离 |
| 1 份离线 | 气隙隔离或不可变 |
| 0 个错误 | 通过还原测试验证 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `json` | 标准库 | 恢复状态追踪 |
| `datetime` | 标准库 | 时间线记录 |
| `pathlib` | 标准库 | 备份路径验证 |

## 参考资料

- CISA 勒索软件指南：https://www.cisa.gov/stopransomware/ransomware-guide
- NIST SP 1800-26：https://www.nccoe.nist.gov/data-integrity-recovering-ransomware
- NoMoreRansom：https://www.nomoreransom.org/
