# 标准与参考资料 - RSA 密钥对管理

## 主要标准

### NIST FIPS 186-5 - 数字签名标准（DSS）
- **URL**：https://csrc.nist.gov/publications/detail/fips/186/5/final
- **描述**：规定 RSA 数字签名的生成与验证
- **RSA 最小要求**：2048 位密钥

### RFC 8017 - PKCS #1：RSA 密码学规范版本 2.2
- **URL**：https://www.rfc-editor.org/rfc/rfc8017
- **描述**：定义 RSA 密钥格式、OAEP 加密和 PSS 签名
- **密钥操作**：RSAEP、RSADP、RSASP1、RSAVP1

### RFC 5958 - 非对称密钥包（PKCS#8 v2）
- **URL**：https://www.rfc-editor.org/rfc/rfc5958
- **描述**：存储用的私钥信息语法

### RFC 7468 - PKIX、PKCS 和 CMS 结构的文本编码
- **URL**：https://www.rfc-editor.org/rfc/rfc7468
- **描述**：PEM 编码格式规范

### NIST SP 800-57 第 1 部分 Rev. 5 - 密钥管理
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
- **描述**：密钥长度建议与生命周期管理
- **RSA 2048**：2030 年前可接受
- **RSA 3072+**：建议用于 2030 年后的场景

### NIST SP 800-131A Rev. 2 - 密码算法过渡
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-131a/rev-2/final
- **描述**：算法选择的过渡指南
- **PKCS#1 v1.5 签名**：仅限遗留使用
- **RSA-PSS**：推荐用于所有新应用

## Python 库参考

### cryptography (pyca/cryptography)
- **RSA 密钥生成**：`cryptography.hazmat.primitives.asymmetric.rsa`
- **序列化**：`cryptography.hazmat.primitives.serialization`
- **签名**：`cryptography.hazmat.primitives.asymmetric.padding`
- **文档**：https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/
