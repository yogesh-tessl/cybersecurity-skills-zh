# API 参考：Ed25519 数字签名 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| cryptography | >=41.0 | Ed25519 密钥生成、签名、验证 |

## CLI 使用方法

```bash
# 生成密钥对
python scripts/agent.py --generate-keys --output-dir /keys/

# 对文件签名
python scripts/agent.py --sign release.tar.gz --private-key /keys/ed25519_private.pem

# 验证文件
python scripts/agent.py --verify release.tar.gz --public-key /keys/ed25519_public.pem
```

## 函数

### `generate_keypair(output_dir, key_name) -> dict`
使用 `Ed25519PrivateKey.generate()` 生成密钥，通过 `private_bytes(PEM, PKCS8, NoEncryption)` 和 `public_bytes(PEM, SubjectPublicKeyInfo)` 序列化。

### `sign_message(private_key_path, message) -> dict`
通过 `load_pem_private_key()` 加载密钥，调用 `key.sign(message)`。返回 base64 和十六进制签名。

### `sign_file(private_key_path, file_path) -> dict`
对文件内容签名，写入包含签名、哈希、时间戳的 `.ed25519.sig` JSON 文件。

### `verify_message(public_key_path, message, signature_b64) -> dict`
调用 `key.verify(signature, message)`。捕获 `InvalidSignature` 异常。

### `verify_file(public_key_path, file_path, sig_path) -> dict`
对照 `.ed25519.sig` JSON 验证文件，检查哈希是否匹配。

## cryptography API

| 方法 | 用途 |
|------|------|
| `Ed25519PrivateKey.generate()` | 生成 32 字节私钥 |
| `private_key.sign(data)` | 创建 64 字节签名 |
| `public_key.verify(signature, data)` | 验证签名 |
| `load_pem_private_key(data, password)` | 加载 PEM 密钥 |

## 输出格式

```json
{
  "verifications": [{"file": "release.tar.gz", "valid": true}],
  "valid": 3, "invalid": 0
}
```
