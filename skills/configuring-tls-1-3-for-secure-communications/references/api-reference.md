# TLS 1.3 配置 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| cryptography | `pip install cryptography` | X.509 证书解析 |
| ssl | 标准库 | TLS 连接测试 |
| sslyze | `pip install sslyze` | 全面的 TLS/SSL 扫描器 |

## Python ssl 模块方法

| 方法 | 描述 |
|--------|-------------|
| `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` | 创建 TLS 客户端上下文 |
| `ctx.minimum_version = ssl.TLSVersion.TLSv1_3` | 设置最低 TLS 版本 |
| `ctx.wrap_socket(sock, server_hostname=)` | 用 TLS 封装套接字 |
| `ssock.cipher()` | 获取协商后的密码元组 |
| `ssock.getpeercert(binary_form=True)` | 获取服务器证书 DER 字节 |

## TLS 1.3 密码套件

| 密码套件 | 安全性 |
|-------------|----------|
| TLS_AES_256_GCM_SHA384 | 推荐 |
| TLS_AES_128_GCM_SHA256 | 推荐 |
| TLS_CHACHA20_POLY1305_SHA256 | 推荐（适用于移动端） |

## 已废弃版本

| 版本 | 状态 | 风险 |
|---------|--------|------|
| SSL 3.0 | 已废弃（RFC 7568） | POODLE 攻击 |
| TLS 1.0 | 已废弃（RFC 8996） | BEAST、CRIME 攻击 |
| TLS 1.1 | 已废弃（RFC 8996） | 弱密码算法 |

## 外部参考资料

- [RFC 8446 TLS 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
- [Mozilla SSL 配置生成器](https://ssl-config.mozilla.org/)
- [sslyze 文档](https://nabla-c0d3.github.io/sslyze/documentation/)
- [cryptography.io 文档](https://cryptography.io/)
