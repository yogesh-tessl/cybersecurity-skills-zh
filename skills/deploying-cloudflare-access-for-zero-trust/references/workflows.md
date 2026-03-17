# Cloudflare Access 零信任部署工作流程

## 阶段 1：账户设置（第 1 天）

1. 创建 Cloudflare 账户并导航至零信任（Zero Trust）仪表板
2. 选择团队名称（WARP 注册的组织标识符）
3. 根据用户数量选择订阅计划
4. 配置认证：添加主要身份提供商（IdP）（Okta、Entra ID、Google Workspace）
5. 如需为承包商或合作伙伴添加第二身份提供商
6. 在 IdP 层面启用 MFA 要求

## 阶段 2：隧道部署（第 2-3 天）

### 2.1 安装 cloudflared
1. 在私有网络内的服务器上安装 `cloudflared`
2. 使用 `cloudflared tunnel login` 进行认证
3. 创建命名隧道：`cloudflared tunnel create <name>`
4. 在 `config.yml` 中配置入口规则，将主机名映射到内部服务
5. 路由 DNS：`cloudflared tunnel route dns <tunnel> <hostname>`

### 2.2 高可用性
1. 部署多个 `cloudflared` 实例以实现冗余
2. 使用 `cloudflared tunnel run --protocol quic` 提升性能
3. 配置 systemd 服务以实现自动重启
4. 通过 Cloudflare 仪表板监控隧道健康状态

### 2.3 私有网络路由
1. 添加私有网络路由：`cloudflared tunnel route ip add 10.0.0.0/8 <tunnel-id>`
2. 在 WARP 设备设置中配置分流隧道（split tunnel）
3. 为私有 DNS 解析设置 DNS 回退域名

## 阶段 3：访问应用配置（第 4-5 天）

1. 为每个内部服务创建 Access 应用
2. 为每个应用定义访问策略：
   - 包含规则：邮件域名、IdP 组、服务令牌
   - 要求规则：设备安全态势（device posture）、国家限制
   - 排除规则：特定用户或 IP
3. 根据应用敏感度配置会话有效期
4. 为敏感应用启用目的说明（purpose justification）功能
5. 使用试点用户测试访问

## 阶段 4：WARP 客户端部署（第 2 周）

1. 创建设备注册策略并设置邮件域名限制
2. 通过 MDM（Intune、Jamf、SCCM）部署 WARP 客户端
3. 安装 Cloudflare 根证书用于 TLS 检测
4. 配置分流隧道设置以访问私有网络
5. 启用设备安全态势检查：操作系统版本、磁盘加密、防火墙

## 阶段 5：Gateway 与 DLP 配置（第 3 周）

1. 启用 DNS 过滤并封锁特定类别（恶意软件、钓鱼）
2. 配置 HTTP 检测策略
3. 为敏感数据检测设置 DLP 配置文件
4. 为高风险 Web 类别启用浏览器隔离（browser isolation）
5. 配置 CASB 以监控 SaaS 应用

## 阶段 6：监控与优化（持续进行）

1. 启用 Logpush 向 SIEM 推送日志（S3、Splunk、Datadog）
2. 监控 Access 审计日志中的拒绝请求
3. 查看隧道健康指标
4. 优化分流隧道配置
5. 开展季度访问策略审查
