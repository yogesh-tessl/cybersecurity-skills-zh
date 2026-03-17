# 标准 - AWS GuardDuty 发现自动化

## MITRE ATT&CK 映射
- TA0001 初始访问：UnauthorizedAccess 发现
- TA0003 持久化：Persistence:IAMUser 发现
- TA0005 防御规避：Stealth 发现
- TA0006 凭据访问：CredentialAccess 发现
- TA0010 数据外泄：Exfiltration 发现
- TA0040 影响：CryptoCurrency/Trojan 发现

## NIST 800-53
- IR-4：事件处理
- IR-5：事件监控
- SI-4：系统监控
- AU-6：审计记录审查

## AWS 安全最佳实践
- 在所有区域启用 GuardDuty
- 通过 Organizations 配置多账户
- 每 15 分钟发布一次发现
- 与 Security Hub 集成
