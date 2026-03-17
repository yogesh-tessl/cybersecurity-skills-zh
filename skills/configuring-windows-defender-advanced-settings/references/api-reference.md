# Windows Defender 高级设置 — API 参考

## PowerShell Cmdlet

| Cmdlet | 描述 |
|--------|------|
| `Get-MpComputerStatus` | Defender 服务状态、特征库版本 |
| `Get-MpPreference` | 所有 Defender 配置首选项 |
| `Set-MpPreference` | 修改 Defender 设置 |
| `Get-MpThreatDetection` | 最近的威胁检测记录 |
| `Add-MpPreference -AttackSurfaceReductionRules_Ids` | 启用 ASR 规则 |

## 关键 ASR 规则 GUID

| GUID | 规则 |
|------|------|
| `be9ba2d9-53ea-4cdc-84e5-9b1eeee46550` | 阻断来自电子邮件的可执行内容 |
| `d4f940ab-401b-4efc-aadc-ad5f3c50688a` | 阻断 Office 创建子进程 |
| `3b576869-a4ec-4529-8536-b80a7769e899` | 阻断 Office 创建可执行内容 |
| `5beb7efe-fd9a-4556-801d-275e5ffc04cc` | 阻断混淆脚本执行 |
| `56a863a9-875e-4185-98a7-b882c64b5ce5` | 阻断滥用已签名漏洞驱动 |

## ASR 规则操作值

| 值 | 操作 |
|----|------|
| 0 | 禁用 |
| 1 | 阻断 |
| 2 | 审计 |
| 6 | 警告 |

## 外部参考资料

- [Microsoft ASR 规则参考文档](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [Defender PowerShell 参考文档](https://learn.microsoft.com/en-us/powershell/module/defender/)
- [防篡改保护](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection)
