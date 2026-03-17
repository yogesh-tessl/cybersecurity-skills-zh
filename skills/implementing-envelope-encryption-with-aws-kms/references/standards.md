# 标准与参考 - 使用 AWS KMS 实现信封加密

## AWS 文档

### AWS KMS 开发者指南
- **URL**：https://docs.aws.amazon.com/kms/latest/developerguide/
- **信封加密**：https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#enveloping

### AWS KMS API 参考
- **GenerateDataKey**：https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html
- **Decrypt**：https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html
- **ReEncrypt**：https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html

### AWS Encryption SDK
- **URL**：https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/
- **Python**：https://aws-encryption-sdk-python.readthedocs.io/

## 密码标准

### NIST SP 800-57 第 1 部分 - 密钥管理
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
- **相关性**：密钥层级和密钥封装概念

### NIST SP 800-38F - 密钥封装
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-38f/final
- **描述**：KMS 内部使用的 AES 密钥封装规范

### FIPS 140-2 Level 2（KMS HSM）
- **描述**：KMS HSM 通过 FIPS 140-2 Level 2 验证（CloudHSM 为 Level 3）

## 合规框架

### PCI DSS v4.0 要求 3
- 使用 DEK 和 KEK 分离进行密钥管理
- KMS 满足密钥管理要求

### SOC 2 Type II
- AWS KMS 符合 SOC 2
- 加密控制映射至 CC6.1（逻辑访问控制）

### HIPAA
- KMS 加密满足 ePHI 的加密要求
- 需要与 AWS 签订 BAA

## Python 库

### boto3（Python 的 AWS SDK）
- **URL**：https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/kms.html
- **PyPI**：https://pypi.org/project/boto3/

### aws-encryption-sdk
- **URL**：https://pypi.org/project/aws-encryption-sdk/
- **描述**：支持缓存的高级信封加密
