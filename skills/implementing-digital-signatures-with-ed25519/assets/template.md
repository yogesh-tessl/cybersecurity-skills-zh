# Ed25519 数字签名（Digital Signatures）模板

## 快速参考

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# 生成密钥
private_key = Ed25519PrivateKey.generate()
public_key = private_key.public_key()

# 签名
signature = private_key.sign(b"message data")

# 验证
public_key.verify(signature, b"message data")  # 验证失败时抛出 InvalidSignature
```

## 密钥格式

| 格式 | 私钥大小 | 公钥大小 | 签名大小 |
|--------|-----------------|-----------------|----------------|
| 原始 | 32 字节 | 32 字节 | 64 字节 |
| PEM (PKCS#8) | ~119 字节 | ~90 字节 | N/A |
| SSH | ~83 字节 | ~51 字节 | ~83 字节 |

## 使用场景

- API 请求认证（对请求体签名）
- 软件/代码签名
- 文档签名
- Git 提交签名（ssh-ed25519）
- JWT 签名（EdDSA 算法）
- 证书签名（X.509 with Ed25519）
