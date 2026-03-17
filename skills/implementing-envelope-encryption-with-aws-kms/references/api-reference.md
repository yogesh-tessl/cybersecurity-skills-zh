# API 参考 — 使用 AWS KMS 实现信封加密

## 使用的库
- **boto3**：用于 KMS 密钥管理和数据密钥生成的 AWS SDK
- **cryptography**：使用生成的数据密钥进行本地 AES-256-GCM 加密

## CLI 接口

```
python agent.py --region us-east-1 encrypt --input <file> --output <out> --key-id <kms_key>
python agent.py --region us-east-1 decrypt --input <encrypted> --output <out>
python agent.py --region us-east-1 list-keys
python agent.py --region us-east-1 audit --key-id <kms_key>
```

## 核心函数

### `generate_data_key(kms_key_id, region)`
使用 AWS KMS 生成数据加密密钥（DEK）。
- `kms.generate_data_key(KeyId=key_id, KeySpec="AES_256")`
- 返回明文密钥（用于本地加密）和加密密钥（用于存储）。

### `encrypt_data(plaintext_bytes, kms_key_id, region)`
执行信封加密：通过 KMS 生成 DEK，使用 AES-256-GCM 在本地加密数据，将加密 DEK 与密文一起存储。

### `decrypt_data(envelope, region)`
解密信封：调用 `kms.decrypt(CiphertextBlob=encrypted_key)` 恢复 DEK，然后在本地解密数据。

### `list_kms_keys(region)`
使用 `kms.list_keys()` 和 `kms.describe_key()` 列出带元数据的 KMS 密钥。

### `audit_key_policy(key_id, region)`
审计 KMS 密钥策略中过于宽松的主体（`Principal: "*"`）。
- `kms.get_key_policy(KeyId=key_id, PolicyName="default")`

## boto3 KMS API 调用

| 方法 | 用途 |
|------|------|
| `kms.generate_data_key(KeyId, KeySpec)` | 生成明文 + 加密 DEK |
| `kms.decrypt(CiphertextBlob)` | 将加密 DEK 解密回明文 |
| `kms.list_keys()` | 列出账户中的所有 KMS 密钥 |
| `kms.describe_key(KeyId)` | 获取密钥元数据（状态、用途、来源）|
| `kms.get_key_policy(KeyId, PolicyName)` | 获取密钥资源策略 JSON |

## 依赖项
```
pip install boto3>=1.28 cryptography>=41.0
```
