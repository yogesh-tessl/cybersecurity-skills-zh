# 标准与参考 - 使用 BitLocker 实现磁盘加密

## 主要标准

### NIST SP 800-111 - 存储加密技术指南
- **发布方**：NIST
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-111/final
- **范围**：关于存储加密解决方案规划、实施和维护的指导

### FIPS 140-2/3 - 密码模块安全要求
- **发布方**：NIST
- **相关性**：BitLocker 在配置为 FIPS 合规模式时使用 FIPS 140-2 验证的密码模块

## 合规映射

| 框架 | 要求 | BitLocker 覆盖范围 |
|-----------|------------|-------------------|
| PCI DSS 4.0 | 3.5.1 - 使 PAN 在存储中不可读 | BitLocker 全盘加密 |
| HIPAA | 164.312(a)(2)(iv) - 加密/解密 | BitLocker 保护静态 ePHI |
| GDPR | 第 32(1)(a) 条 - 个人数据加密 | BitLocker 保护静态数据 |
| NIST 800-53 | SC-28 静态信息保护 | BitLocker 加密 |
| NIST 800-171 | 3.13.16 - 静态 CUI 的保密性 | BitLocker 用于 CUI 系统 |
| ISO 27001 | A.10.1.1 - 加密控制策略 | BitLocker 实施 |

## Microsoft 参考

- **BitLocker 概述**：https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- **BitLocker 组策略参考**：https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/bitlocker-group-policy-settings
- **BitLocker 恢复指南**：https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/bitlocker-recovery-guide-plan
- **TPM 建议**：https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations
