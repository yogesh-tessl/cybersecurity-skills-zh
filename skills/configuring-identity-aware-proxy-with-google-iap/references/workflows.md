# Google IAP 配置工作流程

## 阶段 1：前置条件（第 1 天）
1. 启用 IAP API：`gcloud services enable iap.googleapis.com`
2. 启用 Access Context Manager API
3. 配置包含组织品牌的 OAuth 同意界面
4. 为 IAP 创建 OAuth 客户端凭据
5. 验证应用位于 HTTPS 负载均衡器或 Cloud Run/App Engine 之后

## 阶段 2：IAP 启用（第 2-3 天）

### Compute Engine / GKE 后端服务
1. 使用 OAuth 凭据在每个后端服务上启用 IAP
2. 配置健康检查以通过 IAP 工作
3. 验证后端服务防火墙规则仅允许负载均衡器和 IAP 范围
4. 阻止对后端实例的直接访问（移除外部 IP、限制防火墙）

### App Engine
1. 使用 OAuth 凭据在 App Engine 上启用 IAP
2. 验证无 App Engine 防火墙规则绕过 IAP
3. 使用试点用户测试认证流程

### Cloud Run
1. 向 IAP 服务账户授予 Cloud Run Invoker 角色
2. 使用 `--no-allow-unauthenticated` 配置 Cloud Run 服务
3. 在 Cloud Run 前端的后端服务上启用 IAP
4. 测试端到端请求流程

### TCP 转发（SSH/RDP）
1. 向用户组授予 IAP Tunnel Resource Accessor 角色
2. 移除 VM 的公共 IP 地址
3. 配置防火墙规则仅允许 IAP 隧道 IP 范围（35.235.240.0/20）
4. 通过 IAP 隧道测试 SSH/RDP 访问

## 阶段 3：访问控制（第 4-5 天）
1. 创建将 Google 组映射到后端服务的 IAM 绑定
2. 为敏感应用添加访问级别条件
3. 为管理员访问配置基于时间的条件
4. 为 API 访问设置基于路径的条件
5. 使用授权和未授权用户测试每个绑定

## 阶段 4：访问级别（第 6-7 天）
1. 为设备安全态势创建基本访问级别（加密、操作系统、屏幕锁定）
2. 为企业网络创建基于 IP 的访问级别
3. 使用 CEL 为复杂条件创建自定义访问级别
4. 将访问级别应用为 IAM 绑定上的条件
5. 使用合规和不合规设备验证

## 阶段 5：会话与重新认证（第 8 天）
1. 按应用层级配置会话持续时间
2. 设置重新认证方式（LOGIN 或 SECURE_KEY）
3. 测试会话过期和重新认证流程
4. 记录预期的用户体验

## 阶段 6：审计与监控（第 9-10 天）
1. 为 IAP 启用数据访问审计日志
2. 为访问拒绝创建基于日志的指标
3. 为异常模式设置告警
4. 构建 IAP 访问分析仪表板
5. 测试紧急访问程序
