# 标准与参考资料 — TLS 1.3 配置

## 主要标准

### RFC 8446 — 传输层安全（TLS）协议版本 1.3
- **URL**：https://www.rfc-editor.org/rfc/rfc8446
- **描述**：TLS 1.3 核心规范
- **主要变更**：1-RTT 握手、强制前向保密（PFS）、移除 RSA 密钥传输、加密握手消息

### RFC 8447 — TLS 和 DTLS 的 IANA 注册表更新
- **URL**：https://www.rfc-editor.org/rfc/rfc8447
- **描述**：更新 TLS 密码套件和扩展的 IANA 注册表

### RFC 8449 — TLS 记录大小限制扩展
- **URL**：https://www.rfc-editor.org/rfc/rfc8449
- **描述**：允许端点协商最大记录大小

### RFC 8470 — 在 HTTP 中使用早期数据（0-RTT）
- **URL**：https://www.rfc-editor.org/rfc/rfc8470
- **描述**：定义 0-RTT 早期数据与 HTTP 的工作方式（含重放保护）

### RFC 6961 — TLS 多证书状态扩展（OCSP Stapling）
- **URL**：https://www.rfc-editor.org/rfc/rfc6961
- **描述**：允许服务器在握手期间提供 OCSP 响应

### RFC 6797 — HTTP 严格传输安全（HSTS）
- **URL**：https://www.rfc-editor.org/rfc/rfc6797
- **描述**：强制浏览器对所有连接使用 HTTPS

## NIST 指南

### NIST SP 800-52 第2版 — TLS 实施指南
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final
- **描述**：TLS 部署的联邦指南
- **TLS 1.3**：推荐用于所有新部署
- **TLS 1.2**：使用批准的密码套件时可接受
- **TLS 1.0/1.1**：禁止使用

### NIST SP 800-57 第三部分第1版 — 特定应用密钥管理
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-3/rev-1/final
- **描述**：TLS 的密钥管理指导

## 测试工具

### testssl.sh
- **URL**：https://testssl.sh/
- **GitHub**：https://github.com/drwetter/testssl.sh
- **描述**：检查 TLS/SSL 配置的命令行工具

### SSL Labs 服务器测试
- **URL**：https://www.ssllabs.com/ssltest/
- **描述**：在线 TLS 配置分析器（Qualys）

### Mozilla SSL 配置生成器
- **URL**：https://ssl-config.mozilla.org/
- **描述**：为各类服务器生成推荐的 TLS 配置

## 合规要求

### PCI DSS v4.0
- TLS 1.0 和早期 TLS 自 2018 年 6 月起禁止使用
- 必须使用 TLS 1.2+；推荐 TLS 1.3
- 必须配置强密码套件

### HIPAA
- 电子健康信息（ePHI）传输时必须加密
- TLS 1.2+ 满足该要求
