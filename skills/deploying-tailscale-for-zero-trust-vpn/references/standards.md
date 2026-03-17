# 标准参考：Tailscale 零信任 VPN

## 协议标准

### WireGuard 协议
- **加密**：ChaCha20 对称加密
- **密钥交换**：Curve25519 Diffie-Hellman
- **MAC**：Poly1305 消息认证
- **哈希**：BLAKE2s 哈希
- **框架**：用于密钥协商的 Noise Protocol Framework

### NIST SP 800-207：零信任架构
- Tailscale 实现身份感知代理（第 3.2.2 节）
- 端到端加密满足传输中数据要求
- 基于 ACL 的访问控制实现最小权限访问
- 通过 WireGuard 密钥建立设备身份映射到设备信任

### NIST SP 800-77：IPsec VPN 指南
- WireGuard 提供了 IPsec 的替代方案，降低了复杂性
- Tailscale 自动化密钥分发和 NAT 穿透
- 网状（Mesh）拓扑消除单点故障

## Tailscale 安全模型

### 身份层
- 通过兼容 OIDC 的身份提供商进行认证
- 与 Okta、Azure AD、Google Workspace、GitHub 的 SSO 集成
- 通过身份提供商策略强制执行 MFA
- 密钥过期强制定期重新认证

### 网络层
- 默认拒绝 ACL 策略（零信任）
- 基于身份和标签的每连接授权
- 不基于网络位置的隐式信任
- 所有流量使用 WireGuard 加密（256 位密钥）

### 设备层
- 每设备唯一 WireGuard 密钥对
- 网络访问前需要设备授权
- Network Lock 防止未授权节点添加
- 临时节点（Ephemeral nodes）用于临时工作负载

## 合规考量

### SOC 2
- 传输中数据的端到端加密
- 基于 ACL 的授权访问控制
- 所有连接事件的审计日志
- 通过协调服务器进行密钥管理

### GDPR
- 数据最小化：Tailscale 仅路由流量，不检查内容
- 加密：所有流量端到端加密
- 自托管选项（Headscale）用于数据主权
- 可按组织策略配置日志保留
