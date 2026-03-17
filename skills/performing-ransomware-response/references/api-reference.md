# API 参考：勒索软件响应

## 勒索软件识别服务

| 服务 | URL | 用途 |
|------|-----|------|
| ID Ransomware | https://id-ransomware.malwarehunterteam.com/ | 上传勒索信或样本进行识别 |
| NoMoreRansom | https://www.nomoreransom.org/en/decryption-tools.html | 免费解密工具 |
| CISA StopRansomware | https://www.cisa.gov/stopransomware | 联邦指导和资源 |

## OFAC 制裁筛查

| 资源 | URL | 用途 |
|------|-----|------|
| OFAC SDN 名单 | https://sanctionssearch.ofac.treas.gov/ | 检查勒索软件组织是否受制裁 |
| OFAC 指导意见 | https://home.treasury.gov/policy-issues/financial-sanctions | 勒索软件付款指南 |

## 关键遏制命令

| 操作 | 命令 | 说明 |
|------|------|------|
| 阻断 SMB | `netsh advfirewall firewall add rule name="Block SMB" dir=in action=block protocol=TCP localport=445` | 阻止横向移动 |
| 阻断 RDP | `netsh advfirewall firewall add rule name="Block RDP" dir=in action=block protocol=TCP localport=3389` | 阻止 RDP |
| 禁用账号 | `Disable-ADAccount -Identity <username>` | 禁用受攻陷的 AD 账号 |

## 恢复验证

| 检查项 | 命令 | 说明 |
|--------|------|------|
| 备份完整性 | `veeamcli verify` | 验证备份是否未被加密 |
| 密码重置 | `Set-ADAccountPassword` | 重置所有域密码 |
| DC 健康状态 | `dcdiag /v` | 验证重建的域控制器 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | 查询勒索软件识别 API |
| `hashlib` | 标准库 | 对加密文件样本计算哈希 |
| `json` | 标准库 | 事件追踪和报告 |

## 参考资料

- CISA 勒索软件指南：https://www.cisa.gov/stopransomware/ransomware-guide
- NIST SP 1800-26：https://www.nccoe.nist.gov/data-integrity-recovering-ransomware
- NoMoreRansom：https://www.nomoreransom.org/
- Veeam 恢复：https://www.veeam.com/ransomware-recovery.html
