# DCSync 持久化检测 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| ldap3 | `pip install ldap3` | 用于 AD 权限枚举的 LDAP 目录查询 |
| impacket | `pip install impacket` | 网络协议工具包 — secretsdump.py 用于 DCSync |
| pyad | `pip install pyad` | Windows 活动目录接口 |

## 关键 ldap3 方法

| 方法 | 描述 |
|--------|-------------|
| `Server(ip, get_info=ALL)` | 创建 LDAP 服务器连接对象 |
| `Connection(server, user, password, authentication=NTLM)` | 使用 NTLM 认证绑定到 AD |
| `conn.search(search_base, search_filter, attributes)` | 查询目录对象 |
| `conn.entries` | 访问搜索结果条目 |
| `conn.unbind()` | 关闭 LDAP 连接 |

## 用于 DCSync 检测的关键 GUID

| GUID | 权限 |
|------|-------|
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

## Windows 事件 ID

| 事件 ID | 描述 |
|----------|-------------|
| 4662 | 目录服务对象被访问（复制 GUID 表示 DCSync） |
| 4624 | 登录事件 — 与来自非 DC 源的复制活动关联 |

## MITRE ATT&CK 映射

| 技术 | ID |
|-----------|----|
| 操作系统凭据转储：DCSync | T1003.006 |

## 外部参考

- [impacket secretsdump.py](https://github.com/fortra/impacket/blob/master/examples/secretsdump.py)
- [ldap3 文档](https://ldap3.readthedocs.io/)
- [微软 DCSync 检测](https://learn.microsoft.com/en-us/defender-for-identity/credential-access-alerts)
