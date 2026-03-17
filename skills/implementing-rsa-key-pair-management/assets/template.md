# RSA 密钥对管理模板

## 密钥生成检查清单

- [ ] 选择密钥长度（新部署最低 3072 位）
- [ ] 使用安全随机数生成器生成密钥对
- [ ] 使用强口令（AES-256）保护私钥
- [ ] 计算并记录密钥指纹（SHA-256）
- [ ] 对私钥设置严格的文件权限
- [ ] 将公钥存储在可访问位置
- [ ] 记录密钥元数据（长度、算法、创建日期）

## 密钥元数据模板

```json
{
  "key_id": "rsa-prod-001",
  "algorithm": "RSA",
  "key_size": 4096,
  "public_exponent": 65537,
  "fingerprint_sha256": "<hex-digest>",
  "created_at": "2024-01-01T00:00:00Z",
  "expires_at": "2025-01-01T00:00:00Z",
  "usage": ["sign", "verify"],
  "owner": "security-team",
  "version": 1
}
```

## 密钥轮换计划

| 环境 | 轮换频率 | 宽限期 |
|------------|-------------------|--------------|
| 生产 | 12 个月 | 30 天 |
| 预发布 | 6 个月 | 14 天 |
| 开发 | 3 个月 | 7 天 |

## 快速参考

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# 生成密钥
key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

# 签名（RSA-PSS）
signature = key.sign(data, padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())

# 验证
key.public_key().verify(signature, data, padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
```
