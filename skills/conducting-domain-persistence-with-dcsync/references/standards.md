# 标准与参考 - DCSync 域持久化

## MITRE ATT&CK 参考

| 技术 ID | 名称 | 战术 |
|-------------|------|--------|
| T1003.006 | OS 凭据转储：DCSync | 凭据访问 |
| T1558.001 | 窃取或伪造 Kerberos 票据：黄金票据（Golden Ticket） | 凭据访问 |
| T1222.001 | 文件和目录权限修改 | 防御规避 |
| T1098 | 账户操控 | 持久化 |
| T1078.002 | 合法账户：域账户 | 持久化 |

## 重要研究

- MITRE ATT&CK T1003.006：https://attack.mitre.org/techniques/T1003/006/
- Netwrix：使用 Mimikatz 的 DCSync 攻击检测
- JumpCloud：DCSync 是什么？关键 AD 攻击解析
- The Hacker Recipes：DCSync 技术文档
- Atomic Red Team T1003.006 测试程序

## 威胁行为者使用情况

- APT28（Fancy Bear）- 使用 DCSync 进行凭据收割
- APT29（Cozy Bear）- SolarWinds 攻击活动中使用了 DCSync
- FIN6 - 金融网络犯罪组织
- Wizard Spider - Ryuk 勒索软件攻击活动
