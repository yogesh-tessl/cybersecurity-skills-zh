# 使用 AWS KMS 实现信封加密（Envelope Encryption）模板

## 前置条件检查清单

- [ ] 具有 KMS 访问权限的 AWS 账户
- [ ] IAM 策略允许 kms:GenerateDataKey、kms:Decrypt、kms:ReEncrypt
- [ ] 已创建 KMS 客户托管密钥（CMK）
- [ ] 已为 KMS 事件启用 CloudTrail 日志记录
- [ ] 已安装 boto3 和 cryptography Python 库

## IAM 策略模板

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:GenerateDataKey",
        "kms:Decrypt",
        "kms:ReEncrypt*",
        "kms:DescribeKey"
      ],
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/your-key-id"
    }
  ]
}
```

## KMS 密钥策略模板

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowKeyAdministration",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::123456789012:role/KeyAdmin"},
      "Action": [
        "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*",
        "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:Disable*",
        "kms:Get*", "kms:Delete*", "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AllowKeyUsage",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::123456789012:role/AppRole"},
      "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncrypt*"],
      "Resource": "*"
    }
  ]
}
```

## 快速参考

```python
import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

kms = boto3.client('kms')

# 加密
resp = kms.generate_data_key(KeyId='alias/my-key', KeySpec='AES_256')
plaintext_key = resp['Plaintext']
encrypted_key = resp['CiphertextBlob']

nonce = os.urandom(12)
ciphertext = AESGCM(plaintext_key).encrypt(nonce, data, None)
# 存储：encrypted_key + nonce + ciphertext

# 解密
resp = kms.decrypt(CiphertextBlob=encrypted_key)
plaintext_key = resp['Plaintext']
data = AESGCM(plaintext_key).decrypt(nonce, ciphertext, None)
```

## 费用估算

| 操作 | 单价 | 备注 |
|-----------|-------|-------|
| KMS API 请求 | $0.03 / 10,000次 | GenerateDataKey、Decrypt |
| CMK 存储 | $1.00 / 月 | 每个客户托管密钥 |
| 密钥轮换 | 免费 | 每年自动轮换 |
