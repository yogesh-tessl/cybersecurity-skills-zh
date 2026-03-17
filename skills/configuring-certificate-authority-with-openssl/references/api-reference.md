# 使用 OpenSSL 配置证书颁发机构 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| cryptography | `pip install cryptography` | X.509 证书生成、解析和验证 |
| pyOpenSSL | `pip install pyOpenSSL` | 用于证书操作的 OpenSSL 封装 |

## 关键 cryptography 方法

| 方法 | 描述 |
|--------|-------------|
| `x509.CertificateBuilder()` | 构建 X.509 证书 |
| `rsa.generate_private_key(65537, key_size)` | 生成 RSA 私钥 |
| `x509.load_pem_x509_certificate(data)` | 解析 PEM 证书 |
| `cert.subject.rfc4514_string()` | 获取 RFC 4514 格式的主题字符串 |
| `x509.random_serial_number()` | 生成唯一序列号 |

## OpenSSL CLI 命令

| 命令 | 用途 |
|---------|---------|
| `openssl req -x509 -newkey rsa:4096 -sha256 -days 3650` | 创建自签名 CA |
| `openssl req -new -key server.key -out server.csr` | 生成 CSR |
| `openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key` | 签署证书 |
| `openssl verify -CAfile ca.crt server.crt` | 验证证书链 |
| `openssl x509 -in cert.pem -text -noout` | 显示证书详情 |

## 证书最佳实践

| 参数 | 推荐值 |
|-----------|-------------------|
| 根 CA 密钥长度 | RSA 4096 或 EC P-384 |
| 服务器密钥长度 | RSA 2048+ 或 EC P-256 |
| 签名算法 | SHA-256 或 SHA-384 |
| 根 CA 有效期 | 10-20 年 |
| 服务器证书有效期 | 1 年（公网最长 398 天） |

## 外部参考资料

- [cryptography.io X.509 文档](https://cryptography.io/en/latest/x509/)
- [OpenSSL 实用手册](https://www.feistyduck.com/library/openssl-cookbook/)
- [RFC 5280 X.509 PKI](https://datatracker.ietf.org/doc/html/rfc5280)
