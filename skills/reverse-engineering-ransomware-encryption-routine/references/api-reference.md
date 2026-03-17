# API 参考：逆向工程勒索软件加密

## 密码学算法常量

| 算法 | 特征 | 描述 |
|------|------|------|
| AES | S-Box 起始字节 `0x63 0x7C 0x77` | AES Rijndael 替换盒 |
| RSA | DER 前缀 `0x30 0x82` | ASN.1 RSA 密钥结构 |
| ChaCha20/Salsa20 | `expand 32-byte k` | 流密码常量 |
| RC4 | 顺序 0-255 状态 | 密钥调度算法初始化 |

## 加密分析技术

| 技术 | 工具 | 用途 |
|------|------|------|
| 熵值分析 | `ent`、Python | 检测加密区域 |
| 常量扫描 | IDA/Ghidra YARA | 查找密码学实现 |
| API 追踪 | x64dbg、Frida | 追踪 CryptEncrypt/BCrypt 调用 |
| 密钥提取 | Volatility3 | 从内存中转储密钥 |

## 勒索软件加密模式

| 模式 | 指标 |
|------|------|
| 全文件加密 | 整个文件熵值 > 7.9 |
| 间歇性加密 | 高熵值块与正常块交替出现 |
| 仅加密头部 | 前 N 字节加密，其余明文 |
| 追加元数据 | 文件比原始更大（末尾有密钥/IV） |

## 常见勒索软件加密方案

| 家族 | 算法 | 密钥管理 |
|------|------|---------|
| LockBit 3.0 | AES-256-CBC + RSA-2048 | 每文件 AES 密钥，RSA 加密 |
| BlackCat/ALPHV | ChaCha20 + RSA-4096 | Rust 实现 |
| Royal | AES-256-CBC + RSA-2048 | 间歇性加密 |
| Akira | ChaCha20 | 部分文件加密 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `hashlib` | 标准库 | SHA256 哈希 |
| `struct` | 标准库 | 二进制数据解析 |
| `re` | 标准库 | 模式提取 |
| `math` | 标准库 | 香农熵计算 |

## 参考资料

- ID Ransomware: https://id-ransomware.malwarehunterteam.com/
- NoMoreRansom 解密工具: https://www.nomoreransom.org/en/decryption-tools.html
- Ghidra: https://ghidra-sre.org/
