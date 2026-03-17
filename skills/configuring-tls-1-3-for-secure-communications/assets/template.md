# TLS 1.3 配置模板

## 预配置检查清单

- [ ] 验证 OpenSSL 版本 >= 1.1.1（`openssl version`）
- [ ] 从受信任 CA 获取有效 TLS 证书
- [ ] 识别所有需要 TLS 的服务器端点
- [ ] 确定最低 TLS 版本（仅 1.2 或 1.3）
- [ ] 规划证书续签自动化（Let's Encrypt / ACME）
- [ ] 审查合规要求（PCI-DSS、HIPAA）

## nginx 配置模板

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
ssl_prefer_server_ciphers off;
ssl_ecdh_curve X25519:secp256r1:secp384r1;
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;
ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```

## Python TLS 1.3 客户端模板

```python
import ssl
import socket

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_default_certs()

with socket.create_connection(("example.com", 443)) as sock:
    with context.wrap_socket(sock, server_hostname="example.com") as tls:
        print(f"Protocol: {tls.version()}")
        print(f"Cipher: {tls.cipher()}")
```

## 验证命令

```bash
# 测试 TLS 1.3 支持
openssl s_client -connect example.com:443 -tls1_3

# 显示完整证书链
openssl s_client -connect example.com:443 -showcerts

# 列出支持的密码套件
openssl s_client -connect example.com:443 -cipher 'ALL' -tls1_3

# 使用 testssl.sh 测试
./testssl.sh --protocols --ciphers --headers example.com
```

## 安全响应头检查清单

| 响应头 | 值 | 用途 |
|--------|-------|---------|
| Strict-Transport-Security | max-age=63072000; includeSubDomains; preload | 强制 HTTPS |
| X-Content-Type-Options | nosniff | 防止 MIME 嗅探 |
| X-Frame-Options | DENY | 防止点击劫持 |
| Content-Security-Policy | default-src 'self' | 防止 XSS |
| Referrer-Policy | strict-origin-when-cross-origin | 限制 Referer 泄漏 |
