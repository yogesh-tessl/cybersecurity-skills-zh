# 使用 Duo 配置多因素认证（MFA）工作流程

## 工作流程 1：Duo Authentication Proxy 部署
1. 在专用服务器上安装 Duo Authentication Proxy
2. 在 authproxy.cfg 中配置 AD/LDAP 主要认证
3. 添加 Duo API 凭据（ikey、skey、api_host）
4. 初始测试时设置 failmode=safe，生产环境改为 secure
5. 启动 Duo Proxy 服务，验证连通性
6. 配置 VPN/应用将 Proxy 用作 RADIUS 服务器
7. 在全面部署前使用试点组测试

## 工作流程 2：用户注册
1. 管理员创建 Duo 用户（手动或 AD 同步）
2. 用户收到注册邮件/链接
3. 用户安装 Duo Mobile 应用
4. 用户扫描二维码绑定设备
5. 用户完成测试认证
6. 管理员在管理面板中验证注册状态

## 工作流程 3：MFA 疲劳攻击响应
1. 检测到单个用户收到多次快速推送通知
2. 通过 SIEM 集成向安全团队告警
3. 临时锁定用户的 Duo 账户
4. 联系用户确认是否为本人发起认证
5. 若为未授权：重置凭据，调查来源
6. 若为已授权：对用户进行安全教育，启用 Verified Push
7. 更新策略，为受影响组要求使用 Verified Push

## 工作流程 4：Duo 故障转移与紧急访问
1. Duo 云服务不可达
2. Authentication Proxy 检查 failmode 设置
3. 若 failmode=secure：拒绝所有访问（最安全）
4. 若 failmode=safe：仅允许主要认证（业务连续性）
5. 管理员监控 Duo 状态页面等待恢复
6. 恢复后：审查中断期间的所有认证记录
7. 调查故障转移期间的任何可疑访问
