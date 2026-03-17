# API 参考：Windows CIS Benchmark 加固

## CIS Benchmark 章节

| 章节 | 主题 |
|------|------|
| 1 | 账户策略（密码、锁定） |
| 2 | 本地策略（审计、用户权限、安全选项） |
| 9 | Windows 防火墙 |
| 17 | 高级审计策略 |
| 18 | 管理模板 |
| 19 | 用户配置 |

## PowerShell 命令

### 密码策略
```powershell
net accounts
# 或
Get-ADDefaultDomainPasswordPolicy
```

### 审计策略
```powershell
auditpol /get /category:*
```

### 防火墙状态
```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled
```

### 注册表检查
```powershell
Get-ItemProperty -Path 'HKLM:\...' -Name 'ValueName'
```

## 关键注册表设置

| 路径 | 值 | 推荐值 |
|------|-----|--------|
| `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel` | DWORD | 5（仅 NTLMv2） |
| `HKLM\...\Policies\System\EnableLUA` | DWORD | 1（已启用 UAC） |
| `HKLM\...\LanManServer\Parameters\SMB1` | DWORD | 0（已禁用） |
| `HKLM\...\Policies\System\ConsentPromptBehaviorAdmin` | DWORD | 2 |

## 密码策略设置

| 设置 | CIS 建议 |
|------|---------|
| 最小长度 | >= 14 个字符 |
| 最大有效期 | <= 365 天 |
| 最小有效期 | >= 1 天 |
| 复杂性 | 已启用 |
| 锁定阈值 | <= 5 次尝试 |
| 锁定持续时间 | >= 15 分钟 |

## 高级审计策略

| 子类别 | 推荐值 |
|--------|--------|
| 凭据验证 | 成功和失败 |
| 登录/注销 | 成功和失败 |
| 账户管理 | 成功 |
| 进程创建 | 成功 |
| 策略更改 | 成功 |

## GPO 导出与分析

### 导出 GPO
```powershell
gpresult /H gpo-report.html
```

### Secedit 导出
```cmd
secedit /export /cfg security-config.inf
```

## 自动化工具

### Microsoft Security Compliance Toolkit
```powershell
# 从 Microsoft 下载
# 包含 GPO 基线和 LGPO 工具
LGPO.exe /g .\GPO-Backup
```

### CIS-CAT
```bash
# CIS 配置评估工具
cis-cat.bat -b benchmark.xml -p "CIS Windows 11 Enterprise"
```

## Windows 可选功能

### 检查 SMBv1
```powershell
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```

### 禁用 SMBv1
```powershell
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```
