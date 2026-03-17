# AES 加密实施模板

## 实施前检查清单

- [ ] 识别数据分类级别和合规要求
- [ ] 确定密钥管理策略（本地、HSM、KMS）
- [ ] 选择 AES 模式（推荐使用 GCM 进行认证加密）
- [ ] 定义密钥派生参数（算法、迭代次数）
- [ ] 规划 nonce/IV 生成策略
- [ ] 确定加密文件格式和元数据存储方式
- [ ] 审查合规要求（PCI-DSS、HIPAA、GDPR）

## 配置参数

```yaml
encryption:
  algorithm: AES-256-GCM
  key_length: 256
  nonce_length: 96  # bits
  tag_length: 128   # bits

key_derivation:
  algorithm: PBKDF2-SHA256
  iterations: 600000
  salt_length: 128  # bits

file_format:
  magic_bytes: "AES256GCM"
  version: 1
  header: "magic || version || salt || nonce"
  body: "ciphertext || tag"
```

## 集成代码模板

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import os

def encrypt_data(plaintext: bytes, password: str) -> bytes:
    """使用 AES-256-GCM 加密数据。"""
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    key = kdf.derive(password.encode())
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return salt + nonce + ciphertext

def decrypt_data(data: bytes, password: str) -> bytes:
    """解密 AES-256-GCM 加密的数据。"""
    salt = data[:16]
    nonce = data[16:28]
    ciphertext = data[28:]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    key = kdf.derive(password.encode())
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
```

## 测试检查清单

- [ ] 加密并解密一个小型文本文件
- [ ] 加密并解密一个大型二进制文件（>100MB）
- [ ] 验证密码错误时抛出认证错误
- [ ] 验证篡改密文时抛出认证错误
- [ ] 验证多次加密时 nonce 的唯一性
- [ ] 测量加密吞吐量（MB/s）
- [ ] 测试空文件和边界情况

## 常见陷阱

| 陷阱 | 影响 | 缓解措施 |
|---------|--------|------------|
| 相同密钥复用 nonce | GCM 模式下机密性完全丧失 | 每次加密始终生成随机 nonce |
| PBKDF2 迭代次数过低 | 暴力破解密码攻击 | 使用最少 600,000 次迭代 |
| 使用 ECB 模式 | 密文中的模式泄漏 | 始终使用 GCM 或 CBC（禁止 ECB）|
| 无认证机制 | 密文被篡改而未被检测 | 使用 AEAD 模式（GCM、CCM）|
| 硬编码密钥 | 密钥泄露 | 使用 KMS、HSM 或环境变量 |
| 无密钥轮换 | 长期暴露窗口 | 实施定期密钥轮换策略 |
