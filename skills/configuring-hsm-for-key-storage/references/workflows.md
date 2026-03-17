# 工作流 — HSM 密钥存储

## 工作流 1：SoftHSM2 初始化

```bash
# 安装 SoftHSM2
# Ubuntu: apt install softhsm2
# macOS: brew install softhsm

# 初始化令牌
softhsm2-util --init-token --slot 0 --label "MyToken" --pin 1234 --so-pin 5678

# 列出令牌
softhsm2-util --show-slots
```

## 工作流 2：通过 PKCS#11 生成密钥

```
[连接 HSM]
（打开会话，使用 PIN 登录）
      |
[生成密钥]：
  对称：AES-256（CKM_AES_KEY_GEN）
  非对称：RSA-4096（CKM_RSA_PKCS_KEY_PAIR_GEN）
  非对称：EC P-256（CKM_EC_KEY_PAIR_GEN）
      |
[设置密钥属性]：
  CKA_EXTRACTABLE = False
  CKA_SENSITIVE = True
  CKA_TOKEN = True（持久化存储）
  CKA_LABEL = "my-key-001"
      |
[密钥存储在 HSM 中]
（返回句柄，不返回密钥材料）
```

## 工作流 3：密码学操作

```
[应用程序请求]
      |
[打开 PKCS#11 会话]
      |
[按标签/ID 查找密钥]
      |
[在 HSM 上执行操作]：
  签名：    C_SignInit + C_Sign
  验证：    C_VerifyInit + C_Verify
  加密：    C_EncryptInit + C_Encrypt
  解密：    C_DecryptInit + C_Decrypt
      |
[向应用程序返回结果]
（密钥永不离开 HSM）
      |
[关闭会话]
```

## 工作流 4：HSM 密钥仪式（根 CA）

```
[准备气隔离 HSM 工作站]
      |
[多人认证]
（M-of-N 密钥托管人到场）
      |
[在 HSM 中生成根 CA 密钥]
（CKA_EXTRACTABLE=False）
      |
[签署根 CA 证书]
（自签名，有效期 20 年）
      |
[导出根 CA 证书]
（仅导出公钥证书）
      |
[将 HSM 存入保险箱/金库]
（离线保管，直至下次签名仪式）
```
