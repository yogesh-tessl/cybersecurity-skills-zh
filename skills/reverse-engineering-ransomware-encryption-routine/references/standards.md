# 勒索软件加密标准参考（Ransomware Encryption Standards Reference）

## 各家族常见加密方案
| 家族 | 对称算法 | 非对称算法 | 密钥长度 |
|--------|-----------|-----------|----------|
| Rhysida | AES-256-CTR | RSA-4096 | 256 位 |
| Qilin.B | AES-256-CTR/ChaCha20 | RSA-4096 OAEP | 256 位 |
| Medusa | AES-256 | RSA 公钥 | 256 位 |
| LockBit 3.0 | AES-256-CTR | Curve25519 | 256 位 |
| BlackCat/ALPHV | AES-128/ChaCha20 | RSA-2048 | 128/256 位 |
| Conti | ChaCha20 | RSA-4096 | 256 位 |

## Windows 加密 API 速查表
| 函数 | 用途 |
|----------|---------|
| CryptAcquireContext | 获取加密提供程序句柄 |
| CryptGenKey | 生成对称/非对称密钥 |
| CryptImportKey | 导入密钥 Blob |
| BCryptOpenAlgorithmProvider | 打开 CNG 算法提供程序 |
| BCryptGenerateSymmetricKey | 创建对称密钥 |

## MITRE ATT&CK 技术
- T1486：为影响而加密数据（Data Encrypted for Impact）
- T1490：阻止系统恢复（Inhibit System Recovery）
- T1083：文件和目录发现（File and Directory Discovery）
- T1082：系统信息发现（System Information Discovery）

## 参考资料
- [No More Ransom 解密工具](https://www.nomoreransom.org/en/decryption-tools.html)
- [ID Ransomware](https://id-ransomware.malwarehunterteam.com/)
