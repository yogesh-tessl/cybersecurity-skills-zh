# LDAP 安全加固 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| ldap3 | `pip install ldap3` | 用于安全审计的 LDAP 协议客户端 |

## 关键 ldap3 方法

| 方法 | 描述 |
|--------|-------------|
| `Server(ip, port, use_ssl, tls, get_info=ALL)` | 创建带 TLS 配置的 LDAP 服务器 |
| `Connection(server, user, password, authentication=NTLM)` | 认证绑定 |
| `Connection(server, auto_bind=True)` | 匿名绑定测试 |
| `conn.search(base, filter, attributes)` | 搜索目录对象 |

## LDAP 安全设置（GPO）

| 设置 | 注册表路径 | 推荐值 |
|---------|--------------|-------------------|
| LDAP 签名 | `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity` | 2（要求） |
| 通道绑定 | `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding` | 2（始终） |
| 简单绑定 | GPO：网络安全：LDAP 客户端签名要求 | 要求签名 |

## 安全检查

| 检查项 | 风险 | 严重级别 |
|-------|------|----------|
| 允许匿名绑定 | 用户/组枚举 | 严重 |
| LDAPS 不可用 | 明文凭据传输 | 高 |
| LDAP 签名未强制执行 | 通过 LDAP 的 NTLM 中继 | 高 |
| 通道绑定已禁用 | 凭据中继攻击 | 中 |

## 外部参考

- [ldap3 文档](https://ldap3.readthedocs.io/)
- [Microsoft LDAP 签名](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server)
- [CIS AD 基准](https://www.cisecurity.org/benchmark/microsoft_windows_server)
