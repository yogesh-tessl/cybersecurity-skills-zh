# HSM 密钥存储 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| boto3 | `pip install boto3` | AWS CloudHSM 和 KMS API |
| python-pkcs11 | `pip install python-pkcs11` | 用于 HSM 操作的 PKCS#11 接口 |

## 关键 boto3 CloudHSMv2 方法

| 方法 | 描述 |
|--------|-------------|
| `describe_clusters()` | 列出 CloudHSM 集群 |
| `describe_backups()` | 列出集群备份 |
| `create_cluster(HsmType, SubnetIds)` | 创建新集群 |
| `create_hsm(ClusterId, AvailabilityZone)` | 向集群添加 HSM |
| `initialize_cluster(ClusterId, SignedCert, TrustAnchor)` | 初始化集群 |

## 关键 boto3 KMS 方法（自定义密钥存储）

| 方法 | 描述 |
|--------|-------------|
| `create_custom_key_store()` | 创建由 CloudHSM 支持的 KMS 自定义密钥存储 |
| `describe_key(KeyId)` | 获取密钥元数据（含 CustomKeyStoreId） |
| `create_key(Origin="AWS_CLOUDHSM", CustomKeyStoreId=)` | 在 HSM 中创建密钥 |

## PKCS#11 操作

| 函数 | 描述 |
|----------|-------------|
| `C_Initialize` | 初始化 PKCS#11 库 |
| `C_OpenSession` | 与 HSM 建立会话 |
| `C_Login` | 使用 HSM PIN 进行认证 |
| `C_GenerateKeyPair` | 生成非对称密钥对 |
| `C_Sign / C_Verify` | 密码学签名操作 |

## HSM 类型

| 类型 | 使用场景 |
|------|----------|
| AWS CloudHSM | 云原生 FIPS 140-2 Level 3 |
| Thales Luna | 企业级本地部署 HSM |
| nCipher nShield | 高保障代码签名 |

## 外部参考资料

- [AWS CloudHSM 文档](https://docs.aws.amazon.com/cloudhsm/)
- [boto3 CloudHSMv2](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/cloudhsmv2.html)
- [PKCS#11 标准](https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html)
