# Cloudflare Access 零信任 - 标准与参考

## NIST SP 800-207：零信任架构
- **第 2 节**：ZTA 原则 - Cloudflare Access 实现每次请求身份验证
- **第 3.2 节**：增强的身份治理 - 访问策略执行持续授权
- **第 4.2 节**：基于云的 SDP - Cloudflare Tunnel 映射到软件定义边界架构
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-207/final

## CISA 零信任成熟度模型 v2.0
- **身份**：通过集成 IdP 支持的 SSO 与 MFA
- **设备**：WARP 客户端对 OS、加密、EDR 的姿态检查
- **网络**：Cloudflare Tunnel 消除入站防火墙规则
- **应用**：每应用的 Access 策略与会话控制
- **URL**：https://www.cisa.gov/zero-trust-maturity-model

## Cloudflare 文档
- **Cloudflare One 概述**：https://developers.cloudflare.com/cloudflare-one/
- **Cloudflare Access**：https://developers.cloudflare.com/cloudflare-one/policies/access/
- **Cloudflare Tunnel**：https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/
- **WARP 部署**：https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/
- **设备姿态**：https://developers.cloudflare.com/cloudflare-one/identity/devices/
- **Logpush**：https://developers.cloudflare.com/logs/about/
- **零信任参考架构**：https://developers.cloudflare.com/reference-architecture/implementation-guides/zero-trust/

## SOC 2 Type II
- Cloudflare 维持 SOC 2 Type II 认证
- Access 审计日志为 CC6.1（逻辑访问）、CC6.3（基于角色的访问）提供证据
- **URL**：https://www.cloudflare.com/trust-hub/compliance-resources/

## GDPR
- Cloudflare 按照 EU GDPR 要求处理数据
- 面向 EU 流量的数据本地化选项
- **URL**：https://www.cloudflare.com/trust-hub/gdpr/
