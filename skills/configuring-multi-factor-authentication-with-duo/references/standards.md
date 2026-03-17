# 标准与参考 - 使用 Duo 配置多因素认证

## NIST 标准
- **NIST SP 800-63B**：数字身份指南 - 认证和生命周期管理
  - AAL1：单因素认证
  - AAL2：多因素认证（Duo Push、TOTP）
  - AAL3：基于硬件的抗钓鱼认证（FIDO2、PIV）
- **NIST SP 800-53 Rev 5**：IA-2、IA-2(1)、IA-2(2)、IA-2(6)、IA-2(8)、IA-3、IA-5

## Duo 文档
- **Duo 认证代理**：https://duo.com/docs/authproxy-reference
- **Duo for RDP**：https://duo.com/docs/rdp
- **Duo Unix（SSH）**：https://duo.com/docs/duounix
- **Duo Web SDK**：https://duo.com/docs/duoweb
- **Duo Verified Push**：https://duo.com/blog/webauthn-passwordless-fido2-explained-componens-passwordless-architecture
- **Duo Admin API**：https://duo.com/docs/adminapi

## CISA 指导
- **CISA MFA 指南**：联邦机构的抗钓鱼 MFA 要求
- **EO 14028**：改善国家网络安全行政令 - MFA 授权

## 合规
- **PCI DSS 4.0**：要求 8.3.1 - 所有访问持卡人数据环境（CDE）需 MFA
- **HIPAA**：45 CFR 164.312(d) - 人员或实体认证
- **SOX**：特权财务系统访问的 MFA
- **CMMC**：级别 2 - IA.L2-3.5.3 多因素认证
