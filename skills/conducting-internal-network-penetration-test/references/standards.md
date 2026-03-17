# 标准 — 内部网络渗透测试

## 框架
- PTES：http://www.pentest-standard.org/
- OSSTMM v3：https://www.isecom.org/OSSTMM.3.pdf
- NIST SP 800-115：https://csrc.nist.gov/publications/detail/sp/800-115/final
- MITRE ATT&CK Enterprise：https://attack.mitre.org/matrices/enterprise/

## 内部测试的关键 MITRE ATT&CK 技术

| 战术 | 技术 | ID |
|------|------|-----|
| 发现 | 网络服务发现 | T1046 |
| 凭证访问 | LLMNR/NBT-NS 投毒 | T1557.001 |
| 凭证访问 | Kerberoasting | T1558.003 |
| 凭证访问 | 操作系统凭证提取 | T1003 |
| 横向移动 | 远程服务：SMB | T1021.002 |
| 横向移动 | 哈希传递 | T1550.002 |
| 权限提升 | 域策略修改 | T1484 |
| 采集 | 来自网络共享驱动器的数据 | T1039 |

## 合规要求

| 标准 | 内部渗透测试要求 |
|------|---------------|
| PCI DSS v4.0 | 要求 11.4.2 — 每年进行内部渗透测试 |
| ISO 27001 | A.18.2.3 — 技术合规审查 |
| SOC 2 | CC7.1 — 检测与监控 |
| NIST CSF | PR.IP-12, DE.CM |
