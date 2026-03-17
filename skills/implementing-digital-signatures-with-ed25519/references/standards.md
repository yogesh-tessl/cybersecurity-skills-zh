# 标准与参考 - 使用 Ed25519 实现数字签名

## 主要标准

### RFC 8032 - Edwards 曲线数字签名算法（EdDSA）
- **URL**：https://www.rfc-editor.org/rfc/rfc8032
- **描述**：定义 Ed25519 和 Ed448 签名算法

### RFC 8709 - SSH 的 Ed25519 和 Ed448 公钥算法
- **URL**：https://www.rfc-editor.org/rfc/rfc8709
- **描述**：Ed25519 的 SSH 密钥格式

### NIST FIPS 186-5 - 数字签名标准
- **URL**：https://csrc.nist.gov/publications/detail/fips/186/5/final
- **描述**：将 EdDSA 纳入已批准的签名算法

### RFC 7748 - 安全椭圆曲线
- **URL**：https://www.rfc-editor.org/rfc/rfc7748
- **描述**：定义 Curve25519 和 Curve448

## Python 库

### cryptography (pyca/cryptography)
- **Ed25519**：`cryptography.hazmat.primitives.asymmetric.ed25519`
- **文档**：https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/

### PyNaCl (libsodium)
- **URL**：https://pynacl.readthedocs.io/
- **Ed25519**：`nacl.signing`
- **文档**：https://pynacl.readthedocs.io/en/latest/signing/

## 相关资料

### Daniel J. Bernstein 等 - 高速高安全性签名
- **URL**：https://ed25519.cr.yp.to/
- **描述**：原始 Ed25519 论文和参考实现
