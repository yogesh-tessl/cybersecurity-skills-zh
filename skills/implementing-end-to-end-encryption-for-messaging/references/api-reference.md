# API 参考 — 为消息传递实现端对端加密

## 使用的库
- **cryptography**：X25519 密钥交换、HKDF 密钥派生、AES-256-GCM 加密

## CLI 接口

```
python agent.py keygen                                    # 生成 X25519 密钥对
python agent.py exchange                                  # 模拟密钥交换
python agent.py demo                                      # 完整 E2EE 演示流程
python agent.py encrypt --message <text> --key <hex>      # 加密消息
python agent.py decrypt --nonce <hex> --ciphertext <hex> --key <hex>
```

## 核心函数

### `generate_keypair()`
生成用于 Diffie-Hellman 密钥交换的 X25519 密钥对。
- `X25519PrivateKey.generate()` -> 私钥
- `private_key.public_key()` -> 公钥
- 返回十六进制编码的私钥和公钥。

### `derive_shared_secret(my_private_hex, their_public_hex)`
执行 X25519 ECDH 密钥交换，并通过 HKDF-SHA256 派生对称密钥。
- `my_private.exchange(their_public)` -> 32 字节原始共享密钥
- `HKDF(algorithm=SHA256(), length=32, info=b"e2ee-messaging-v1").derive(shared)`

### `encrypt_message(message, shared_key_hex)`
使用随机 12 字节 nonce 的 AES-256-GCM 加密明文。
- `AESGCM(key).encrypt(nonce, plaintext, None)` -> 带 GCM 标签的密文

### `decrypt_message(nonce_hex, ciphertext_hex, shared_key_hex)`
解密并验证密文。若被篡改则抛出 `InvalidTag` 异常。

## cryptography API 调用

| 类 | 模块 | 用途 |
|----|------|------|
| `X25519PrivateKey` | `cryptography.hazmat.primitives.asymmetric.x25519` | ECDH 私钥 |
| `X25519PublicKey` | 同上 | ECDH 公钥 |
| `AESGCM` | `cryptography.hazmat.primitives.ciphers.aead` | 认证加密 |
| `HKDF` | `cryptography.hazmat.primitives.kdf.hkdf` | 密钥派生 |

## 依赖项
```
pip install cryptography>=41.0
```
