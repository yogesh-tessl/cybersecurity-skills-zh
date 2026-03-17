# API 参考：RSA 密钥对生命周期管理审计

## API 详情
rsa.generate_private_key()、key.public_key()、序列化 PEM/DER、密钥强度 2048/4096

## 安装
```bash
pip install cryptography
```

## 库

| 库 | 用途 |
|----|------|
| `cryptography` | 密码学客户端/SDK |

## 认证

| 方法 | 头部 |
|------|------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
