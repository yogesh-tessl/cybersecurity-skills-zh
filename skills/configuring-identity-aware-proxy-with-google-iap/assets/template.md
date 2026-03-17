# Google Cloud IAP - 配置检查清单

## 项目信息
| 字段 | 值 |
|-------|-------|
| GCP 项目 | ecommerce-internal-prod |
| 组织 | E-Commerce Corp |
| IAP OAuth 品牌 | Corporate Applications |
| 负责人 | 安全工程部门 |

## IAP 后端服务配置

| 服务 | 平台 | IAP 已启用 | 访问级别 | 重认证 | 授权组 |
|---------|----------|-------------|-------------|---------|--------|
| admin-dashboard | GKE | 是 | managed-device | 1h / SECURE_KEY | admins@ |
| internal-api | Cloud Run | 是 | corp-network | 8h / LOGIN | engineering@ |
| monitoring | GKE | 是 | 无 | 8h / LOGIN | sre@, engineering@ |
| hr-portal | Compute Engine | 是 | high-trust | 4h / LOGIN | hr@ |
| finance-app | Compute Engine | 是 | high-trust | 1h / SECURE_KEY | finance@ |
| wiki | App Engine | 是 | 无 | 8h / LOGIN | all-staff@ |

## 访问级别

| 级别名称 | 类型 | 设备策略 | 加密 | IP 限制 | 地区 |
|-----------|------|--------------|------------|---------------|--------|
| managed-device | 基础 | 管理员批准，屏幕锁 | 已加密 | 无 | US, GB |
| corp-network | 基础 | 无 | 无 | 203.0.113.0/24 | US |
| high-trust | 自定义（CEL） | 管理员批准，已加密 | 已加密 | 企业网络 或 ChromeOS | US |

## IAP TCP 隧道访问

| 虚拟机 | 区域 | IAP 隧道 | 授权组 | 已移除外部 IP |
|----|------|-----------|--------|-------------------|
| bastion-1 | us-central1-a | SSH | sre@ | 是 |
| db-admin | us-central1-b | SSH | dba@ | 是 |
| windows-admin | us-east1-b | RDP | admins@ | 是 |

## 验证检查清单
- [x] 所有内部后端服务已启用 IAP
- [x] 直接访问已阻断（无公共 IP，防火墙规则限制为 LB + IAP）
- [x] 敏感服务已应用访问级别
- [x] 已按敏感度分层配置重认证
- [x] 已创建不带访问级别条件的应急 IAM 绑定
- [ ] 服务账户程序化访问已测试
- [x] 审计日志已启用并流入 BigQuery
- [x] 已创建访问拒绝告警策略

## 签字确认
| 角色 | 姓名 | 日期 | 已批准 |
|------|------|------|----------|
| 安全架构师 | _________________ | __________ | [ ] |
| 云平台负责人 | _________________ | __________ | [ ] |
