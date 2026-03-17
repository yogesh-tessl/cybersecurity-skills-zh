# 标准与参考资料 - 零知识证明（Zero-Knowledge Proof）认证

## 学术参考

### Schnorr 身份识别协议
- **论文**："智能卡的高效签名生成"（Claus-Peter Schnorr，1989 年）
- **标准**：ISO/IEC 9798-5（使用零知识技术的实体认证）

### Fiat-Shamir 启发式方法
- **论文**："如何证明你自己"（Fiat, Shamir，1986 年）
- **描述**：使用哈希函数将交互式零知识证明转换为非交互式

### RFC 8235 - Schnorr 非交互式零知识证明
- **URL**：https://www.rfc-editor.org/rfc/rfc8235
- **描述**：标准化的 Schnorr NIZKP

### RFC 5054 - SRP（安全远程密码协议，Secure Remote Password）
- **URL**：https://www.rfc-editor.org/rfc/rfc5054
- **描述**：零知识密码认证协议

## Python 库

### py-ecc
- **URL**：https://github.com/ethereum/py_ecc
- **描述**：用于零知识证明的椭圆曲线操作

### cryptography
- **URL**：https://cryptography.io/
- **描述**：哈希函数、模运算支持
