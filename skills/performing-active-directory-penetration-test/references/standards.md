# 标准 - Active Directory 渗透测试

## 关键框架
- MITRE ATT&CK for Enterprise：https://attack.mitre.org/matrices/enterprise/
- ANSSI AD 安全指南：https://www.cert.ssi.gouv.fr/uploads/guide-ad.html
- Microsoft 分层管理模型：https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model

## AD 测试的 MITRE ATT&CK 技术

| 技术 | ID | 描述 |
|-----------|----|-------------|
| Kerberoasting | T1558.003 | 窃取 Kerberos TGS 票据进行离线破解 |
| AS-REP Roasting | T1558.004 | 针对未启用预认证的账户 |
| DCSync | T1003.006 | 通过 DRSUAPI 复制域凭据 |
| 黄金票据（Golden Ticket）| T1558.001 | 使用 krbtgt 哈希伪造 TGT |
| 哈希传递（Pass-the-Hash）| T1550.002 | 使用 NTLM 哈希进行认证 |
| 非受限委派 | T1558 | 滥用委派窃取 TGT |
| ADCS 滥用 | T1649 | 利用配置错误的证书模板 |

## AD 安全基准
- CIS Microsoft Windows Server 基准
- STIG（安全技术实施指南）Windows 版
- Microsoft 安全合规工具包
