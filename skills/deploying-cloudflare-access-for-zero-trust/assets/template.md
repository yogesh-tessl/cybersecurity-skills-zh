# Cloudflare Access 零信任（Zero Trust）部署检查清单

## 项目信息
| 字段 | 值 |
|-------|-------|
| 组织 | TechStartup Inc |
| Cloudflare 账户 | CF-XXXXXXX |
| Team 名称 | techstartup |
| 套餐 | Zero Trust Teams（50 席位） |
| 开始日期 | 2026-01-25 |

## 身份提供商配置
- [x] 主 IdP：Google Workspace（OIDC）
- [x] IdP 层面强制 MFA
- [ ] 承包商备用 IdP：GitHub OAuth
- [x] 邮件域限制：@techstartup.com

## 隧道部署

| 隧道名称 | 服务器 | 网络 | 路由 | 状态 |
|-------------|--------|---------|--------|--------|
| prod-tunnel | prod-bastion (10.1.0.5) | 生产 VPC | wiki, grafana, api | 健康 |
| staging-tunnel | staging-bastion (10.2.0.5) | 预发布 VPC | staging-* | 健康 |

## 访问应用

| 应用 | 类型 | 域名 | 会话时长 | 策略 | 状态 |
|-------------|------|--------|---------|----------|--------|
| 内部 Wiki | self_hosted | wiki.techstartup.com | 8h | 2（允许 Eng, 全拒） | 活跃 |
| Grafana | self_hosted | grafana.techstartup.com | 8h | 2（允许 SRE, 全拒） | 活跃 |
| 内部 API | self_hosted | api.techstartup.com | 4h | 3（允许 Backend, Service Token, 全拒） | 活跃 |
| 预发布应用 | self_hosted | staging.techstartup.com | 4h | 2（允许 Eng, 全拒） | 活跃 |
| SSH 跳板 | ssh | ssh.techstartup.com | 2h | 1（允许 SRE） | 活跃 |

## 设备态势规则
- [x] 磁盘加密：必须（Windows BitLocker, macOS FileVault）
- [x] 操作系统版本：Windows >= 10.0.19045, macOS >= 14.0
- [x] 防火墙：已启用
- [ ] CrowdStrike 集成：待部署

## WARP 注册情况

| 平台 | 已注册 | 总数 | 覆盖率 |
|----------|----------|-------|----------|
| macOS | 32 | 35 | 91.4% |
| Windows | 12 | 13 | 92.3% |
| Linux | 2 | 2 | 100% |
| 合计 | 46 | 50 | 92.0% |

## 签字确认

| 角色 | 姓名 | 日期 | 已批准 |
|------|------|------|----------|
| CTO | _________________ | __________ | [ ] |
| 安全负责人 | _________________ | __________ | [ ] |
