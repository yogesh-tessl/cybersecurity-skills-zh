# ZPA 零信任网络访问（ZTNA）部署检查清单

## 项目信息
| 字段 | 值 |
|-------|-------|
| 组织 | Acme Financial Corp |
| ZPA 客户 ID | 12345678 |
| ZPA 云 | zscaler.net（美国） |
| 项目负责人 | 安全架构团队 |
| 开始日期 | 2026-01-20 |

## 预部署

### 身份提供商
- [x] IdP 已配置：Microsoft Entra ID（SAML 2.0）
- [x] SCIM 预置已启用，用于用户/组同步
- [x] 所有用户已强制 MFA
- [x] 用户组已映射：Engineering、HR、Finance、Contractors

### 网络要求
- [x] 允许出站 HTTPS（443）到 *.private.zscaler.com
- [x] 允许出站 HTTPS（443）到 *.zpath.net
- [x] 已验证 App Connector 虚拟机到所有内部 FQDN 的 DNS 解析
- [ ] 混合访问已配置分裂隧道 DNS

## App Connector 部署

| Connector 名称 | 组 | 位置 | 虚拟机规格 | 状态 |
|---------------|-------|----------|----------|--------|
| ac-dc-east-01 | DC-East | AWS us-east-1 | t3.medium | 健康 |
| ac-dc-east-02 | DC-East | AWS us-east-1 | t3.medium | 健康 |
| ac-dc-west-01 | DC-West | AWS us-west-2 | t3.medium | 健康 |
| ac-dc-west-02 | DC-West | AWS us-west-2 | t3.medium | 健康 |

## 应用分段

| 分段名称 | 应用 | 端口 | 服务器组 | 绕过策略 |
|-------------|-------------|-------|-------------|--------|
| HR 应用 | hr-portal.internal.corp | 443 | DC-East | 从不 |
| 财务工具 | finance.internal.corp, reports.internal.corp | 443 | DC-East | 从不 |
| 工程 | git.internal.corp, ci.internal.corp, wiki.internal.corp | 22, 443 | DC-East + DC-West | 从不 |
| 监控 | grafana.internal.corp, prometheus.internal.corp | 443, 9090 | DC-West | 从不 |
| 承包商门户 | vendor.internal.corp | 443 | DC-East | 从不 |

## 访问策略

| 规则 | 操作 | 用户/组 | 分段 | 设备态势 | 优先级 |
|------|--------|-------------|----------|---------|----------|
| HR 访问 | 允许 | HR-Department | HR 应用 | 企业受管设备 | 1 |
| 财务访问 | 允许 | Finance-Team | 财务工具 | 企业受管设备 | 2 |
| 工程访问 | 允许 | Engineering, DevOps | 工程 | 开发工作站 | 3 |
| 监控访问 | 允许 | SRE-Team, Engineering | 监控 | 企业受管设备 | 4 |
| 承包商访问 | 允许 | Contractors | 承包商门户 | BYOD | 5 |
| 默认拒绝 | 拒绝 | 所有用户 | 所有分段 | N/A | 99 |

## 设备态势画像

| 画像 | CrowdStrike ZTA | 操作系统版本 | 加密 | 防火墙 |
|---------|----------------|------------|------------|----------|
| 企业受管设备 | >= 60 | Win 10 21H2+ / macOS 13+ | 必须 | 必须 |
| 开发工作站 | >= 70 | Win 10 21H2+ / macOS 13+ | 必须 | 必须 |
| BYOD | N/A | 最新 -1 | 建议 | N/A |

## 迁移进度

| 阶段 | 用户数 | 应用 | 开始日期 | 状态 |
|-------|-------|-------------|-------|--------|
| 阶段 1：IT/安全 | 50 | 全部 | 2026-02-01 | 已完成 |
| 阶段 2：工程 | 200 | Engineering, Monitoring | 2026-02-10 | 已完成 |
| 阶段 3：业务 | 250 | HR, Finance, Contractor | 2026-02-20 | 进行中 |
| VPN 下线 | N/A | N/A | 2026-03-15 | 待处理 |

## 签字确认

| 角色 | 姓名 | 日期 | 已批准 |
|------|------|------|----------|
| CISO | _________________ | __________ | [ ] |
| 网络架构师 | _________________ | __________ | [ ] |
| IT 运维 | _________________ | __________ | [ ] |
