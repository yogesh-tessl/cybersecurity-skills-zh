# API 参考：紫队演练

## Atomic Red Team（PowerShell）

```powershell
# 安装
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1')
Install-AtomicRedTeam -getAtomics

# 执行技术
Invoke-AtomicTest T1059.001 -TestNumbers 1

# 测试后清理
Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
```

## MITRE Caldera API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/v2/operations` | POST | 启动对抗模拟操作 |
| `/api/v2/operations/{id}` | GET | 获取操作状态和结果 |
| `/api/v2/abilities` | GET | 列出可用的 ATT&CK 能力 |
| `/api/v2/adversaries` | GET | 列出对手画像 |

## 常用测试的 ATT&CK 技术

| ID | 技术 | 检测信号 |
|----|------|----------|
| T1059.001 | PowerShell | Sysmon EventCode 1、PowerShell 日志 |
| T1053.005 | 计划任务 | EventCode 4698 |
| T1003.001 | LSASS 访问 | Sysmon EventCode 10 |
| T1550.002 | 哈希传递 | EventCode 4624 含 NTLM Type 3 |
| T1021.002 | PsExec | EventCode 7045（PSEXESVC） |
| T1490 | 卷影副本删除 | vssadmin 进程创建 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `json` | 标准库 | 测试计划和报告管理 |
| `subprocess` | 标准库 | 执行 Atomic Red Team 测试 |
| `datetime` | 标准库 | 检测延迟测量 |

## 参考资料

- Atomic Red Team：https://github.com/redcanaryco/atomic-red-team
- MITRE Caldera：https://github.com/mitre/caldera
- Vectr：https://vectr.io/
- ATT&CK Navigator：https://mitre-attack.github.io/attack-navigator/
