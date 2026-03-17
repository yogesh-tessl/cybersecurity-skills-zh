# 标准与参考 - 补丁管理工作流

## 行业标准
- **NIST SP 800-40 Rev 4**：企业补丁管理规划指南
- **NIST SP 800-53 SI-2**：缺陷修复控制
- **CIS Controls v8 控制 7.3**：执行自动化补丁管理
- **PCI DSS v4.0 要求 6.3**：识别和解决安全漏洞
- **ISO 27001:2022 A.8.8**：技术漏洞管理

## 补丁管理工具
| 工具 | 平台 | 类型 | 许可证 |
|------|----------|------|---------|
| WSUS | Windows | Microsoft 原生 | Windows Server 免费附带 |
| SCCM/MECM | Windows/Linux | 企业终端管理 | Microsoft 许可 |
| Ansible | Linux/Windows | 无代理自动化 | 开源 / Red Hat |
| Intune | Windows/macOS/iOS/Android | 云端 MDM/MAM | Microsoft 365 |
| Jamf Pro | macOS/iOS | Apple 设备管理 | 商业版 |
| Ivanti Patch | 多平台 | 企业补丁 | 商业版 |
| ManageEngine | 多平台 | IT 管理套件 | 商业版 |

## 厂商补丁发布计划
| 厂商 | 计划 | 来源 |
|--------|----------|--------|
| Microsoft | 每月第二个周二 | https://msrc.microsoft.com/update-guide |
| Adobe | 每月第二个周二 | https://helpx.adobe.com/security/products.html |
| Oracle | 季度（1、4、7、10 月） | https://www.oracle.com/security-alerts/ |
| Cisco | 按需 | https://sec.cloudapps.cisco.com/security/center |
| Linux 发行版 | 持续更新 | 发行版特定安全公告 |
