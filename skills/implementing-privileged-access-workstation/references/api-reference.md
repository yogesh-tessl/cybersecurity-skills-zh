# API 参考 — 实施特权访问工作站

## 使用的库
- **subprocess**：执行 PowerShell cmdlet，用于设备加固、组成员资格、软件清单
- **json**：解析 PowerShell ConvertTo-Json 输出

## CLI 接口
```
python agent.py harden
python agent.py admins
python agent.py software
python agent.py network
python agent.py full
```

## 核心函数

### `check_device_hardening()` — 审计 7 项 PAW 加固控制
检查项：Credential Guard、VBS 状态、Secure Boot、BitLocker、AppLocker、
Windows 防火墙配置文件、通过注册表查询 UAC 级别。

### `check_local_admin_group()` — JIT 访问审计
通过 `Get-LocalGroupMember` 枚举本地管理员组成员。
标记与已知管理员账户不匹配的意外成员。

### `check_installed_software()` — 软件白名单执行
从注册表查询已安装软件。对照黑名单检查：
浏览器（Chrome、Firefox）、个人应用（Spotify、Steam、Slack、Zoom、Dropbox）。

### `check_network_restrictions()` — 网络隔离验证
统计出站防火墙阻断规则数量。测试一般互联网连通性。
PAW Tier 0 应阻断互联网 — 仅允许访问管理端点。

### `full_paw_audit()` — 全面合规报告

## PAW 加固检查项
| 检查项 | PowerShell 来源 | 通过标准 |
|-------|------------------|---------------|
| Credential Guard | Win32_DeviceGuard | SecurityServicesRunning > 0 |
| VBS | Win32_DeviceGuard | VirtualizationBasedSecurityStatus = 2 |
| Secure Boot | Confirm-SecureBootUEFI | 返回 True |
| BitLocker | Get-BitLockerVolume | ProtectionStatus = On |
| AppLocker | Get-AppLockerPolicy | RuleCollection 数量 > 0 |
| 防火墙 | Get-NetFirewallProfile | 所有配置文件已启用 |
| UAC | 注册表查询 | ConsentPromptBehaviorAdmin >= 2 |

## 被阻断的软件模式
chrome, firefox, spotify, steam, vlc, zoom, slack, dropbox, itunes, whatsapp, telegram

## 依赖项
无需外部包 — 仅 Python 标准库。
要求：Windows 10/11 企业版，PowerShell 5.1+
