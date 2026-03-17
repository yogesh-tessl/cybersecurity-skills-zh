# API参考：保护OT环境的远程访问

## 会话状态

| 状态 | 描述 |
|------|------|
| pending_approval | 等待管理员审批（供应商会话） |
| approved | 已审批，等待MFA |
| active | MFA已验证，会话进行中 |
| terminated | 由用户、管理员或策略结束 |
| expired | 超过最大时长 |
| denied | 被策略拒绝访问 |

## 用户角色和策略

| 角色 | 需要审批 | 需要陪同 | MFA | 最大时长 |
|------|---------|---------|-----|---------|
| OT操作员 | 否 | 否 | 是 | 8小时 |
| OT工程师 | 否 | 否 | 是 | 4小时 |
| 供应商 | 是 | 是 | 是 | 2小时 |
| 安全分析师 | 否 | 否 | 是 | 4小时 |

## CIP-005-7 R2要求

| 要求 | 控制措施 |
|------|---------|
| R2.1 | DMZ中的中间系统（跳板服务器） |
| R2.2 | 所有远程会话加密 |
| R2.3 | 多因素认证 |
| R2.4 | 会话记录和日志 |
| R2.5 | 不需要时禁用远程访问 |

## PAM解决方案

| 工具 | 功能 |
|------|------|
| CyberArk PAS | 凭据存管、会话记录 |
| BeyondTrust PRA | OT远程访问、会话控制 |
| Claroty SRA | OT专用协议感知访问 |
| Wallix Bastion | 跳板服务器、会话记录 |

## Python库

| 库 | 版本 | 用途 |
|----|------|------|
| `hashlib` | stdlib | 会话ID生成 |
| `json` | stdlib | 报告输出 |
| `datetime` | stdlib | 会话计时/过期 |

## 参考资料

- NERC CIP-005-7: https://www.nerc.com/pa/Stand/Reliability%20Standards/CIP-005-7.pdf
- IEC 62443-3-3: 系统安全要求
- CISA OT远程访问: https://www.cisa.gov/news-events/alerts/
