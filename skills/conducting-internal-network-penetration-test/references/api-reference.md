# 内部网络渗透测试 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| ldap3 | `pip install ldap3` | 用于 AD 枚举的 LDAP 查询 |
| impacket | `pip install impacket` | SMB 中继、凭证提取、横向移动工具 |
| python-nmap | `pip install python-nmap` | nmap 扫描的 Python 封装 |

## 关键工具与命令

| 工具 | 命令 | 用途 |
|------|------|------|
| nmap | `nmap -sV -sC --top-ports 1000 <target>` | 服务版本与脚本扫描 |
| Responder | `responder -I eth0 -A` | LLMNR/NBT-NS 投毒（分析模式） |
| CrackMapExec | `cme smb <target> --gen-relay-list` | 查找禁用 SMB 签名的主机 |
| BloodHound | `bloodhound-python -d domain -u user -p pass` | AD 攻击路径映射 |
| ntlmrelayx | `ntlmrelayx.py -t <target> -smb2support` | NTLM 中继攻击 |

## 常见内部漏洞

| 漏洞 | 影响 | CVSS |
|------|------|------|
| SMB 签名已禁用 | NTLM 中继攻击 | 7.5 |
| 启用 LLMNR/NBT-NS | 凭证捕获 | 7.0 |
| 默认凭证 | 未授权访问 | 9.0 |
| 未修补的 EternalBlue（MS17-010）| 远程代码执行 | 9.8 |
| 可 Kerberoast 的 SPN | 离线密码破解 | 7.5 |

## 用于检测的 Windows 事件 ID

| 事件 ID | 描述 |
|---------|------|
| 4625 | 登录失败（暴力破解指标） |
| 4648 | 使用显式凭证登录 |
| 4768 | Kerberos TGT 请求 |
| 4769 | Kerberos 服务票据请求 |

## 外部参考资料

- [nmap 参考指南](https://nmap.org/book/man.html)
- [ldap3 文档](https://ldap3.readthedocs.io/)
- [impacket 示例](https://github.com/fortra/impacket/tree/master/examples)
- [PTES 技术指南](http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines)
