# API 参考：代码签名验证代理

## 依赖

| 库 | 版本 | 用途 |
|---------|---------|---------|
| cryptography | >=41.0 | Ed25519 密钥生成、签名和验证 |

## CLI 用法

```bash
# 生成密钥对
python scripts/agent.py --generate-keys --output-dir /keys/

# 签名产物
python scripts/agent.py --sign build/app.tar.gz --private-key /keys/signing_key.pem

# 验证产物
python scripts/agent.py \
  --artifacts build/app.tar.gz build/lib.so \
  --public-key /keys/signing_key.pub \
  --output-dir /reports/
```

## 函数

### `generate_ed25519_keypair(output_dir) -> dict`
调用 `Ed25519PrivateKey.generate()`，使用 `private_bytes()` 和 `public_bytes()` 序列化为 PEM 格式。

### `sign_artifact(file_path, private_key_path) -> dict`
通过 `serialization.load_pem_private_key()` 加载 PEM 密钥，调用 `private_key.sign(data)`。将 64 字节签名写入 `.sig` 文件。

### `verify_signature(file_path, signature_path, public_key_path) -> dict`
加载公钥，调用 `public_key.verify(signature, data)`。捕获 `InvalidSignature` 异常。

### `verify_cosign_signature(image) -> dict`
通过 subprocess 运行 `cosign verify <image>` 验证容器镜像签名。

### `batch_verify(artifacts, public_key_path) -> list`
使用相同公钥验证多个产物。

## 使用的 cryptography API

| 类/方法 | 用途 |
|-------------|---------|
| `Ed25519PrivateKey.generate()` | 生成签名密钥对 |
| `private_key.sign(data)` | 签名数据（返回 64 字节） |
| `public_key.verify(signature, data)` | 验证签名 |
| `serialization.load_pem_private_key()` | 加载 PEM 私钥 |

## 输出格式

```json
{
  "summary": {"total": 3, "valid": 2, "invalid": 1},
  "verifications": [{"file": "app.tar.gz", "valid": true, "algorithm": "Ed25519"}]
}
```
