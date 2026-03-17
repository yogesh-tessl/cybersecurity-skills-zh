# API 参考：SSL 证书生命周期管理

## cryptography 库 - CSR 生成

| 类 / 方法 | 描述 |
|----------|------|
| `ec.generate_private_key(ec.SECP256R1())` | 生成 ECDSA P-256 私钥 |
| `rsa.generate_private_key(65537, 2048)` | 生成 RSA 2048 位私钥 |
| `x509.CertificateSigningRequestBuilder()` | 构建 PKCS#10 CSR |
| `.subject_name(x509.Name([...]))` | 设置 CSR 主题 |
| `.add_extension(SubjectAlternativeName(...))` | 添加 SAN 扩展 |
| `.sign(private_key, hashes.SHA256())` | 用私钥签名 CSR |

## cryptography 库 - 证书解析

| 方法 | 描述 |
|------|------|
| `x509.load_pem_x509_certificate(data)` | 解析 PEM 证书 |
| `x509.load_der_x509_certificate(data)` | 解析 DER 证书 |
| `cert.subject` | 获取主题可分辨名称 |
| `cert.issuer` | 获取颁发者可分辨名称 |
| `cert.not_valid_after_utc` | 过期时间 |
| `cert.serial_number` | 证书序列号 |
| `cert.extensions.get_extension_for_oid(OID)` | 获取特定扩展 |

## Python ssl 模块

| 函数 | 描述 |
|------|------|
| `ssl.create_default_context()` | 创建带系统 CA 的 SSL 上下文 |
| `ctx.wrap_socket(sock, server_hostname=host)` | TLS 握手 |
| `s.getpeercert(binary_form=True)` | 获取 DER 编码的服务器证书 |
| `s.getpeercert()` | 获取已解析的证书字典 |

## 证书类型

| 类型 | 验证 | 典型用途 |
|------|------|---------|
| DV | 域名所有权 | 网站、API |
| OV | 组织已验证 | 业务应用 |
| EV | 完整法律核实 | 电商、银行 |
| 通配符 | `*.domain.com` | 多子域名 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `cryptography` | >=41.0 | CSR 生成、证书解析 |
| `ssl` | 标准库 | TLS 握手、远程证书获取 |
| `socket` | 标准库 | TCP 连接 |

## 参考文档

- cryptography docs: https://cryptography.io/en/latest/x509/
- Let's Encrypt ACME: https://letsencrypt.org/docs/
- OCSP Stapling: https://datatracker.ietf.org/doc/html/rfc6960
- Certificate Transparency: https://certificate.transparency.dev/
