# API 参考：零知识证明认证

## hashlib（Python 标准库）

### PBKDF2 密钥派生
```python
import hashlib
key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations)
```

### SHA-256 哈希（Fiat-Shamir 启发式）
```python
challenge = int(hashlib.sha256(data.encode()).hexdigest(), 16) % prime
```

## secrets（Python 标准库）

| 函数 | 描述 |
|------|------|
| `secrets.randbelow(n)` | 密码安全随机整数，范围 [0, n) |
| `secrets.token_hex(n)` | n 字节的随机十六进制字符串 |
| `secrets.token_bytes(n)` | 长度为 n 的随机字节 |

## Schnorr 协议步骤

| 步骤 | 证明者 | 验证者 |
|------|--------|--------|
| 设置 | 私钥 x，公钥 y=g^x mod p | 已知 g, p, y |
| 承诺 | 选取随机 k，发送 r=g^k mod p | 接收 r |
| 挑战 | - | 发送随机 c |
| 响应 | 发送 s = k - c*x mod (p-1) | 检查 g^s * y^c == r mod p |

## Fiat-Shamir 启发式（非交互式）
```
c = H(g || r || y)   # 挑战从哈希派生
s = k - c * x mod (p-1)
```

## ZKP 属性
| 属性 | 保证 |
|------|------|
| 完备性 | 诚实的证明者总能说服验证者 |
| 可靠性 | 不诚实的证明者以高概率失败 |
| 零知识 | 验证者除有效性外不学习任何信息 |

## 参考文档
- Schnorr Protocol: https://en.wikipedia.org/wiki/Schnorr_identification
- RFC 8235 (Schnorr NIZK): https://www.rfc-editor.org/rfc/rfc8235
- hashlib docs: https://docs.python.org/3/library/hashlib.html
- secrets docs: https://docs.python.org/3/library/secrets.html
