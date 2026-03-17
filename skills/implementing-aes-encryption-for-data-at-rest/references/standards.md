# 标准与参考 - 静态数据 AES 加密

## 主要标准

### NIST FIPS 197 - 高级加密标准（AES）
- **URL**：https://csrc.nist.gov/publications/detail/fips/197/final
- **描述**：定义 AES 算法（Rijndael），密钥长度为 128、192 和 256 位
- **分组大小**：128 位（16 字节）
- **密钥长度**：128、192 或 256 位
- **轮数**：10 轮（128 位）、12 轮（192 位）、14 轮（256 位）

### NIST SP 800-38D - 分组密码模式建议：GCM 和 GMAC
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-38d/final
- **描述**：规定用于认证加密的 Galois/Counter Mode（GCM）
- **IV 长度**：GCM 推荐 96 位
- **标签长度**：推荐 128 位（最低 96 位）
- **最大明文量**：每次调用 2^39 - 256 位

### NIST SP 800-132 - 基于密码的密钥派生建议
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-132/final
- **描述**：涵盖从密码派生加密密钥的 PBKDF2
- **最小迭代次数**：600,000（OWASP 2024 年对 PBKDF2-SHA256 的建议）
- **盐值长度**：最小 128 位（16 字节）

### NIST SP 800-38A - 分组密码操作模式建议
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-38a/final
- **描述**：定义 ECB、CBC、CFB、OFB 和 CTR 模式

### NIST SP 800-57 第 1 部分 Rev. 5 - 密钥管理
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
- **描述**：加密密钥长度和算法建议
- **AES-256 安全强度**：256 位
- **建议使用至**：2031 年之后

## RFC 标准

### RFC 5116 - 认证加密接口与算法
- **URL**：https://www.rfc-editor.org/rfc/rfc5116
- **描述**：定义包含 AES-GCM 的 AEAD 接口

### RFC 5869 - 基于 HMAC 的提取和扩展密钥派生函数（HKDF）
- **URL**：https://www.rfc-editor.org/rfc/rfc5869
- **描述**：从现有密钥材料进行密钥派生（不适用于密码）

### RFC 9106 - Argon2 内存困难函数
- **URL**：https://www.rfc-editor.org/rfc/rfc9106
- **描述**：Argon2 密码哈希/密钥派生规范
- **推荐变体**：Argon2id（Argon2i 和 Argon2d 的混合）

## 合规框架

### PCI DSS v4.0 - 要求 3
- 使用强加密技术加密存储的持卡人数据
- AES-256 满足强加密要求
- 需要密钥管理程序

### HIPAA 安全规则 - 45 CFR 164.312(a)(2)(iv)
- 静态 ePHI 加密是可寻址的实施规范
- AES-256 是可接受的加密方法

### GDPR 第 32 条 - 处理安全性
- 加密被列为适当的技术措施
- AES-256 满足个人数据保护的加密要求

## Python 库参考

### cryptography (pyca/cryptography)
- **URL**：https://cryptography.io/en/latest/
- **PyPI**：https://pypi.org/project/cryptography/
- **AES-GCM**：`cryptography.hazmat.primitives.ciphers.aead.AESGCM`
- **PBKDF2**：`cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC`

### PyCryptodome
- **URL**：https://pycryptodome.readthedocs.io/
- **PyPI**：https://pypi.org/project/pycryptodome/
- **AES-GCM**：`Crypto.Cipher.AES` with `MODE_GCM`
