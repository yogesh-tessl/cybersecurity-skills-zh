# 标准与参考 - 配置 Windows Defender 高级设置

## 主要标准

### Microsoft Defender for Endpoint 文档
- **发布机构**：Microsoft
- **URL**：https://learn.microsoft.com/en-us/defender-endpoint/
- **范围**：MDE 部署、配置和管理的完整参考
- **关键章节**：ASR 规则、漏洞利用防护（Exploit Protection）、网络保护、受控文件夹访问

### ASR 规则的 MITRE ATT&CK 映射
- **关联性**：每条 ASR 规则映射到其缓解的特定 ATT&CK 技术
- **关键映射**：
  - 阻止 Office 子进程 → T1566.001（鱼叉式钓鱼附件）
  - 阻止从 LSASS 窃取凭据 → T1003.001（OS 凭据转储：LSASS）
  - 阻止 PSExec/WMI → T1047（WMI）、T1570（横向工具传输）
  - 阻止 WMI 持久化 → T1546.003（WMI 事件订阅）

### CIS Microsoft Windows 11 基准 - 第 18.10 节
- **发布机构**：CIS
- **关联性**：涵盖 Windows Defender 配置设置的 CIS 基准章节

## 合规映射

| 框架 | 要求 | MDE 覆盖 |
|-----------|------------|-------------|
| PCI DSS 4.0 | 5.2 - 反恶意软件机制 | Defender AV + ASR 规则 + 云保护 |
| PCI DSS 4.0 | 5.3.1 - 保持反恶意软件更新 | 自动签名和引擎更新 |
| NIST 800-53 | SI-3 恶意代码保护 | Defender 实时保护 + BAFS |
| NIST 800-53 | SI-4 系统监控 | MDE 遥测 + 高级狩猎 |
| HIPAA | 164.308(a)(5)(ii)(B) - 恶意软件防护 | Defender AV + 勒索软件保护 |
| ISO 27001 | A.12.2.1 - 恶意软件控制 | 完整 MDE 栈 |
| ACSC E8 | 配置 Microsoft Office 宏设置 | Office 宏阻止的 ASR 规则 |

## ASR 规则参考

| GUID | 规则名称 | 推荐模式 |
|------|----------|-----------------|
| BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 | 阻止来自电子邮件的可执行内容 | Block |
| D4F940AB-401B-4EFC-AADC-AD5F3C50688A | 阻止 Office 子进程 | Block |
| 3B576869-A4EC-4529-8536-B80A7769E899 | 阻止 Office 创建可执行文件 | Block |
| 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 | 阻止 Office 注入到进程 | Block |
| D3E037E1-3EB8-44C8-A917-57927947596D | 阻止 JS/VBS 启动可执行文件 | Block |
| 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC | 阻止混淆脚本 | 先审计 |
| 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B | 阻止宏的 Win32 API 调用 | Block |
| 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 | 阻止从 LSASS 窃取凭据 | Block |
| D1E49AAC-8F56-4280-B9BA-993A6D77406C | 阻止 PSExec/WMI 进程创建 | 先审计 |
| B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4 | 阻止不受信任的 USB 进程 | Block |
| E6DB77E5-3DF2-4CF1-B95A-636979351E5B | 阻止 WMI 事件订阅持久化 | Block |
| 56A863A9-875E-4185-98A7-B882C64B5CE5 | 阻止易受攻击的已签名驱动程序 | Block |

## 支持参考

- **ASR 规则参考**：https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- **受控文件夹访问**：https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders
- **网络保护**：https://learn.microsoft.com/en-us/defender-endpoint/network-protection
- **漏洞利用防护**：https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection
