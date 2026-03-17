# API 参考：为静态数据实现 AES 加密

## cryptography 库 - AESGCM

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)
nonce = os.urandom(12)  # 96位 nonce，绝不重用

ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)
```

## 密钥派生 - PBKDF2

```python
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,               # 256位密钥
    salt=os.urandom(16),
    iterations=600_000,      # NIST 2024 推荐值
)
key = kdf.derive(password.encode())
```

## 加密文件格式

```
[salt: 16 字节][nonce: 12 字节][密文 + 标签: 可变长度]
```

| 字段 | 大小 | 用途 |
|------|------|------|
| Salt | 16 字节 | PBKDF2 盐值（每个文件随机生成） |
| Nonce | 12 字节 | GCM nonce（每次加密随机生成） |
| Ciphertext | 可变 | 加密数据 + 16 字节认证标签 |

## AES 模式对比

| 模式 | AEAD | Nonce 大小 | 使用场景 |
|------|------|------------|---------|
| GCM | 是 | 12 字节 | 文件/网络加密 |
| CBC | 否 | 16 字节 | 遗留系统、磁盘加密 |
| CTR | 否 | 16 字节 | 流式加密 |
| XTS | 否 | 16 字节 | 全盘加密 |

## Fernet（高层 API）

```python
from cryptography.fernet import Fernet
key = Fernet.generate_key()
f = Fernet(key)
token = f.encrypt(b"data")
plaintext = f.decrypt(token)
```

### 参考文档

- cryptography AESGCM: https://cryptography.io/en/latest/hazmat/primitives/aead/
- NIST SP 800-38D (GCM): https://csrc.nist.gov/publications/detail/sp/800-38d/final
- NIST FIPS 197 (AES): https://csrc.nist.gov/publications/detail/fips/197/final
