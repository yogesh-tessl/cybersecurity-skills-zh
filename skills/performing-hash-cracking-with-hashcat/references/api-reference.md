# API 参考 — 使用 Hashcat 进行哈希破解

## 使用的库
- **subprocess**：以各种攻击模式执行 Hashcat
- **hashlib**：生成测试哈希（MD5、SHA1、SHA256、SHA512）
- **re**：哈希类型识别的模式匹配
- **pathlib**：读取哈希文件和 potfiles

## CLI 接口
```
python agent.py identify --hash <hash_string>
python agent.py identify --file hashes.txt
python agent.py crack --hash-file hashes.txt --mode 0 --attack dictionary --wordlist rockyou.txt [--rules best64.rule]
python agent.py crack --hash-file hashes.txt --mode 1000 --attack brute --mask "?u?l?l?l?d?d?d?s"
python agent.py parse --potfile hashcat.potfile
python agent.py gen --text "password123" --algo sha256
```

## 核心函数

### `identify_hash(hash_string)` — 检测哈希类型和 Hashcat 模式
匹配 12 种模式：MD5 (0)、SHA1 (100)、SHA256 (1400)、SHA512 (1700)、
NTLM (1000)、bcrypt (3200)、sha512crypt (1800)、md5crypt (500)、NetNTLMv2 (5600)、
Kerberos TGS (13100)、Kerberos AS-REP (18200)。

### `run_hashcat(hash_file, mode, attack, wordlist, rules, mask)` — 执行 Hashcat
攻击模式：`dictionary` (-a 0)、`brute` (-a 3)、`combinator` (-a 1)。

### `parse_hashcat_status(potfile)` — 分析已破解的密码
从 potfile 返回长度分布、字符集分析、热门密码。

### `generate_hash(plaintext, algorithm)` — 创建测试哈希
支持：md5、sha1、sha256、sha512。

## Hashcat 掩码字符集
- `?l` 小写字母，`?u` 大写字母，`?d` 数字，`?s` 特殊字符，`?a` 全部

## 依赖项
系统：hashcat（GPU 加速哈希破解）
无需 Python 包 — 仅标准库。
