# API 参考：勒索软件加密机制分析

## PyCryptodome - 加密测试

### AES 解密
```python
from Crypto.Cipher import AES

# AES-CBC
cipher = AES.new(key, AES.MODE_CBC, iv)
plaintext = cipher.decrypt(ciphertext)

# AES-CTR
cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
plaintext = cipher.decrypt(ciphertext)

# AES-ECB（某些勒索软件使用的弱模式）
cipher = AES.new(key, AES.MODE_ECB)
plaintext = cipher.decrypt(ciphertext)
```

### ChaCha20 解密
```python
from Crypto.Cipher import ChaCha20
cipher = ChaCha20.new(key=key, nonce=nonce)
plaintext = cipher.decrypt(ciphertext)
```

### RSA 密钥分析
```python
from Crypto.PublicKey import RSA
key = RSA.import_key(open("pubkey.pem").read())
print(f"Key size: {key.size_in_bits()} bits")
print(f"Modulus (n): {key.n}")
print(f"Exponent (e): {key.e}")
```

## pefile - 加密 API 导入检测

### 语法
```python
import pefile
pe = pefile.PE("ransomware.exe")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        print(f"{entry.dll.decode()} -> {imp.name}")
```

### 关键 Windows 加密 API
| API | 用途 |
|-----|------|
| `CryptAcquireContext` | 初始化加密提供者 |
| `CryptGenRandom` | CSPRNG 随机字节 |
| `CryptGenKey` | 生成对称密钥 |
| `CryptEncrypt` | 通过 CryptoAPI 加密数据 |
| `CryptImportKey` | 导入密钥 blob |
| `BCryptOpenAlgorithmProvider` | CNG 算法句柄 |
| `BCryptEncrypt` | CNG 加密 |
| `BCryptGenerateKeyPair` | CNG 非对称密钥生成 |

## Volatility 3 - 从内存中恢复密钥

### 语法
```bash
vol3 -f memory.dmp windows.yarascan --yara-rule "aes_key"
vol3 -f memory.dmp windows.malfind
vol3 -f memory.dmp windows.pslist
vol3 -f memory.dmp windows.handles --pid <PID>
```

### AES 密钥调度 YARA 规则
```yara
rule AES_Key_Schedule {
    strings:
        $sbox = { 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76 }
    condition:
        $sbox
}
```

## 熵值分析阈值

| 范围 | 解释 |
|------|------|
| 0-1 | 空/均匀数据 |
| 1-5 | 正常代码/明文 |
| 5-7 | 压缩或混淆 |
| 7-7.9 | 已加密（块密码） |
| 7.9-8.0 | 已加密（流密码/AES-CTR） |

## 已知勒索软件加密方案

| 家族 | 文件密码 | 密钥包装 | 弱点 |
|------|----------|----------|------|
| WannaCry | AES-128-CBC | RSA-2048 | 密钥可能残留在内存中 |
| LockBit 3.0 | AES-256-CTR | RSA-2048 | 无已知弱点 |
| Conti | AES-256-CBC | RSA-4096 | 泄露的构建器暴露了密钥 |
| REvil | Salsa20 | ECDH | 无已知弱点 |
| STOP/Djvu | AES-256-CFB | RSA-1024 | 离线密钥变体可解密 |
| Hive | ChaCha20 | RSA-4096 | 主密钥已被 FBI 恢复 |
| BlackCat | AES-256 | RSA-4096 | 无已知弱点 |
| Babuk | ChaCha20 | ECDH (Curve25519) | 源代码泄露 |
| Akira | ChaCha20 | RSA-4096 | 无已知弱点 |
| Phobos | AES-256-CBC | RSA-1024 | RSA 密钥长度较弱 |

## 文件结构模式

### 常见勒索软件文件布局
```
[encrypted_data][encrypted_aes_key(256B)][iv(16B)][magic_marker(4-8B)]
```

### 识别附加的元数据
```python
with open("file.locked", "rb") as f:
    f.seek(-280, 2)  # 从末尾往前定位 280 字节
    tail = f.read()
    rsa_blob = tail[:256]   # RSA-2048 加密的密钥
    iv = tail[256:272]      # AES IV（16 字节）
    marker = tail[272:]     # 勒索软件魔数标记
```

## NoMoreRansom / ID Ransomware

### 识别
```
上传加密文件 + 勒索信到：
  https://id-ransomware.malwarehunterteam.com/
```

### 免费解密工具
```
检查可用的解密工具：
  https://www.nomoreransom.org/en/decryption-tools.html
```

## Ghidra - 逆向工程加密例程

### 加密识别步骤
```
1. Search > For Strings > "AES", "RSA", "Crypt", "encrypt"
2. Search > For Bytes > AES S-Box: 63 7c 77 7b f2 6b
3. Imports > advapi32.dll / bcrypt.dll 中的加密 API 调用
4. 追踪 CryptEncrypt 的交叉引用以找到加密例程
5. 识别密钥缓冲区大小（16=AES-128，32=AES-256）
6. 检查是 CryptGenRandom 还是 time()/GetTickCount 种子
```
