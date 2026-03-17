# 标准与参考 — SSL 证书生命周期管理（SSL Certificate Lifecycle Management）

## 主要标准

### RFC 5280 — Internet X.509 PKI 证书和 CRL 配置文件
- **URL**：https://www.rfc-editor.org/rfc/rfc5280
- **说明**：核心 X.509 证书格式与证书吊销列表（Certificate Revocation List，CRL）

### RFC 6960 — X.509 在线证书状态协议（OCSP）
- **URL**：https://www.rfc-editor.org/rfc/rfc6960
- **说明**：实时证书吊销检查

### RFC 8555 — 自动证书管理环境（ACME）
- **URL**：https://www.rfc-editor.org/rfc/rfc8555
- **说明**：自动化证书颁发协议（Let's Encrypt 使用）

### RFC 6962 — 证书透明度（Certificate Transparency）
- **URL**：https://www.rfc-editor.org/rfc/rfc6962
- **说明**：TLS 证书的公开日志框架

### RFC 2986 — PKCS #10：证书请求语法
- **URL**：https://www.rfc-editor.org/rfc/rfc2986
- **说明**：CSR 格式规范

### NIST SP 800-57 第 3 部分 — 应用专项密钥管理
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-3/rev-1/final
- **说明**：TLS 证书的密钥管理指南

## 工具

### Let's Encrypt / Certbot
- **URL**：https://letsencrypt.org/
- **Certbot**：https://certbot.eff.org/
- **速率限制**：每个域名每周 50 张证书

### 证书透明度日志
- **Google**：https://ct.googleapis.com/logs
- **crt.sh**：https://crt.sh/（证书搜索）

### Mozilla Observatory
- **URL**：https://observatory.mozilla.org/
- **说明**：包含 TLS 配置的 Web 安全扫描
