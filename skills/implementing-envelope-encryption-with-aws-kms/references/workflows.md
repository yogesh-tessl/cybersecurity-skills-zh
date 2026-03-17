# 工作流程 - 使用 AWS KMS 实施信封加密（Envelope Encryption）

## 工作流程 1：信封加密数据

```
[应用程序]
      |
[调用 KMS GenerateDataKey]
（KeyId=CMK ARN, KeySpec=AES_256）
      |
[KMS 返回]：
  - 明文 DEK（数据加密密钥，32 字节）
  - 加密后的 DEK（密文 blob）
      |
[本地加密数据]
（使用明文 DEK 进行 AES-256-GCM 加密）
      |
[存储]：
  - 加密后的 DEK（密文 blob）
  - 加密后的数据（nonce + 密文 + 认证标签）
  - 加密上下文元数据
      |
[从内存中清除明文 DEK]
```

## 工作流程 2：解密数据

```
[读取存储的数据]
  - 加密后的 DEK
  - 加密后的数据
  - 加密上下文
      |
[调用 KMS Decrypt]
（CiphertextBlob=加密后的 DEK, EncryptionContext）
      |
[KMS 返回明文 DEK]
      |
[本地解密数据]
（使用明文 DEK 进行 AES-256-GCM 解密）
      |
[返回明文数据]
      |
[从内存中清除明文 DEK]
```

## 工作流程 3：密钥轮换

```
[在 CMK 上启用自动密钥轮换]
（KMS 每年轮换一次底层密钥）
      |
[新的 GenerateDataKey 调用使用新的底层密钥]
      |
[旧的加密 DEK 仍可解密]
（KMS 追踪所有底层密钥版本）
      |
[可选：重新加密旧 DEK]
[调用 KMS ReEncrypt 更新 DEK 的加密密钥]
```

## 工作流程 4：多区域加密

```
[主区域（us-east-1）]
  |
  [创建多区域 CMK]
  [复制到 us-west-2、eu-west-1]
  |
  [使用区域端点加密]
  |
[次要区域（us-west-2）]
  |
  [相同的密钥 ID 可用于解密]
  [无需跨区域 API 调用]
```
