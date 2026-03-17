# API 参考——NTLM 中继攻击检测

## Windows 事件 ID

| 事件 ID | 日志 | 描述 |
|---------|------|------|
| 4624 | Security | 成功登录——主要中继检测事件 |
| 4625 | Security | 失败登录——可能表明中继尝试 |
| 5145 | Security | 网络共享对象访问——命名管道监控 |
| 4776 | Security | NTLM 凭据验证 |

## 事件 4624 中用于中继检测的字段

| 字段 | 可疑值 | 重要性 |
|------|--------|--------|
| LogonType | 3（网络） | 中继始终产生网络登录 |
| AuthenticationPackageName | NTLMSSP | 使用 NTLM 而非 Kerberos |
| LmPackageName | NTLM V1 | 降级为 NTLMv1（高度可疑） |
| WorkstationName | 与 IpAddress 不匹配 | 关键中继指标 |
| TargetUserSid | S-1-0-0（NULL SID） | 未认证的中继尝试 |
| LogonGuid | {00000000-...} | 空 GUID 表明存在中继 |
| ImpersonationLevel | Impersonation | 中继使用模拟方式 |

## 可疑命名管道（事件 5145）

| 管道名称 | 服务 | 中继目标 |
|---------|------|---------|
| `spoolss` | 打印后台程序 | PrinterBug/SpoolSample |
| `lsarpc` | LSA | PetitPotam、DFSCoerce |
| `netlogon` | Netlogon | ZeroLogon 中继 |
| `samr` | SAM | 用户枚举 |
| `efsrpc` | EFS | PetitPotam |
| `netdfs` | DFS | DFSCoerce |
| `srvsvc` | 服务器服务 | 通用中继 |

## Splunk 检测查询

```spl
index=wineventlog EventCode=4624 Logon_Type=3 Authentication_Package=NTLM
| eval hostname_ip_match=if(Workstation_Name==src_ip OR isnull(Workstation_Name), "match", "mismatch")
| where hostname_ip_match="mismatch"
| stats count values(src_ip) as source_ips values(Workstation_Name) as workstations by Account_Name, Computer
| where count > 3
```

## Elastic EQL 检测（针对计算机账户的 NTLM 中继）

```eql
sequence by winlog.computer_name with maxspan=5s
  [any where event.code == "5145" and
    winlog.event_data.RelativeTargetName in ("spoolss","netdfs","lsarpc","samr","efsrpc","netlogon") and
    winlog.event_data.SubjectUserName != winlog.computer_name]
  [authentication where event.code in ("4624","4625") and
    winlog.event_data.AuthenticationPackageName == "NTLM" and
    winlog.event_data.LogonType == "3" and
    winlog.event_data.TargetUserName : "*$"]
```

## PowerShell 检测

```powershell
# 查询 NTLM 类型 3 登录事件
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} |
  Where-Object {
    $_.Properties[8].Value -eq 3 -and
    $_.Properties[14].Value -match 'NTLM'
  } | Select-Object TimeCreated,
    @{N='User';E={$_.Properties[5].Value}},
    @{N='Workstation';E={$_.Properties[11].Value}},
    @{N='SourceIP';E={$_.Properties[18].Value}},
    @{N='AuthPkg';E={$_.Properties[14].Value}}

# 检查 SMB 签名
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature
```

## SMB 签名强制执行

```powershell
# 启用 SMB 签名（服务器端要求签名）
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force

# 组策略路径
# Computer Configuration > Policies > Windows Settings > Security Settings >
# Local Policies > Security Options >
# Microsoft network server: Digitally sign communications (always): Enabled
```

## 常见中继工具（检测签名）

| 工具 | 网络特征 |
|------|---------|
| Responder | 来自非权威来源的 LLMNR/NBT-NS 响应 |
| ntlmrelayx | 来自单一源 IP 的快速连续 NTLM 认证 |
| PetitPotam | 通过 lsarpc 管道向 \\attacker\share 发起的 EFS RPC 调用 |
| PrinterBug | 向攻击者监听器发起的 spoolss 管道 RPC 调用 |
| mitm6 | 携带恶意 DNS 服务器的 DHCPv6 响应 |

## MITRE ATT&CK 映射

- **T1557.001** — 中间人攻击：LLMNR/NBT-NS 投毒与 SMB 中继
- **T1187** — 强制认证
- **T1003.001** — 操作系统凭据转储：LSASS 内存
- **TA0006** — 凭据访问（战术）

## 响应检查清单

1. 通过 GPO 在所有域内主机上启用 SMB 签名
2. 禁用 LLMNR：`Set-DnsClientGlobalSetting -SuffixSearchList @("")`
3. 在网络适配器高级设置中禁用 NBT-NS
4. 启用扩展认证保护（EPA）
5. 强制使用 NTLMv2 并拒绝 NTLMv1：`LmCompatibilityLevel = 5`
6. 部署 SMB 签名 GPO：`RequireSecuritySignature = 1`
