# 标准与参考资料 — HSM 密钥存储

## 主要标准

### PKCS#11 v3.0（Cryptoki）
- **URL**：https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html
- **描述**：密码学令牌接口标准 API

### FIPS 140-2 / FIPS 140-3
- **URL**：https://csrc.nist.gov/publications/detail/fips/140/3/final
- **描述**：密码学模块的安全要求
- **CMVP**：https://csrc.nist.gov/projects/cryptographic-module-validation-program

### NIST SP 800-57 第一部分第5版
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
- **描述**：密钥管理建议（高价值密钥须使用 HSM 存储）

## HSM 产品

### SoftHSM2（开发/测试）
- **URL**：https://www.opendnssec.org/softhsm/
- **GitHub**：https://github.com/opendnssec/SoftHSMv2
- **描述**：纯软件实现的 PKCS#11，用于测试环境

### AWS CloudHSM
- **URL**：https://docs.aws.amazon.com/cloudhsm/
- **FIPS**：140-2 Level 3
- **PKCS#11**：https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-library.html

### Azure Dedicated HSM
- **URL**：https://docs.microsoft.com/en-us/azure/dedicated-hsm/
- **FIPS**：140-2 Level 3（Thales Luna）

### Thales Luna HSM
- **URL**：https://cpl.thalesgroup.com/encryption/hardware-security-modules
- **FIPS**：140-2 Level 3

## Python 库

### python-pkcs11
- **URL**：https://python-pkcs11.readthedocs.io/
- **PyPI**：https://pypi.org/project/python-pkcs11/

### PyKCS11
- **URL**：https://github.com/LudovicRousseau/PyKCS11
- **PyPI**：https://pypi.org/project/PyKCS11/
