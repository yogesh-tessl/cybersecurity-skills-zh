# 标准与参考 - 消息端到端加密

## Signal 协议规范

### 双棘轮算法
- **URL**：https://signal.org/docs/specifications/doubleratchet/
- **描述**：端到端加密消息的核心密钥管理算法

### X3DH 密钥协议协议
- **URL**：https://signal.org/docs/specifications/x3dh/
- **描述**：使用扩展三重 Diffie-Hellman 的初始密钥交换

### Sesame 算法
- **URL**：https://signal.org/docs/specifications/sesame/
- **描述**：多设备会话管理

## 密码标准

### RFC 7748 - 安全椭圆曲线（X25519）
- **URL**：https://www.rfc-editor.org/rfc/rfc7748
- **描述**：X25519 Diffie-Hellman 密钥交换

### RFC 5869 - HKDF（基于 HMAC 的密钥派生函数）
- **URL**：https://www.rfc-editor.org/rfc/rfc5869
- **描述**：链式密钥更新的密钥派生

### RFC 8032 - Edwards 曲线数字签名算法（Ed25519）
- **URL**：https://www.rfc-editor.org/rfc/rfc8032
- **描述**：身份密钥签名

### NIST SP 800-38D - AES-GCM
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-38d/final
- **描述**：消息的认证加密

## Python 库

### cryptography
- **X25519**：`cryptography.hazmat.primitives.asymmetric.x25519`
- **HKDF**：`cryptography.hazmat.primitives.kdf.hkdf`
- **AES-GCM**：`cryptography.hazmat.primitives.ciphers.aead.AESGCM`
