# 活跃安全攻陷遏制 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| requests | `pip install requests` | 用于主机隔离的 EDR API 调用 |
| falconpy | `pip install crowdstrike-falconpy` | CrowdStrike Falcon SDK |
| ldap3 | `pip install ldap3` | 通过 LDAP 禁用 AD 账号 |

## CrowdStrike Falcon 主机隔离

```python
from falconpy import Hosts
hosts = Hosts(client_id="ID", client_secret="SECRET")
hosts.perform_action(action_name="contain", ids=["device_id"])
```

## 遏制措施

| 措施 | 方法 | 范围 |
|------|------|------|
| 主机隔离 | EDR API（CrowdStrike、Defender） | 单个端点 |
| 账号禁用 | `Disable-ADAccount` / LDAP | 用户身份 |
| IP 阻断 | 防火墙规则 / NGFW API | 网络边界 |
| 会话撤销 | `Revoke-AzureADUserAllRefreshToken` | 云会话 |
| 令牌失效 | IdP API | OAuth/SAML 令牌 |

## NIST IR 阶段

| 阶段 | 措施 |
|------|------|
| 遏制 | 隔离、禁用、阻断 |
| 根除 | 清除恶意软件、修补漏洞 |
| 恢复 | 还原、验证、监控 |

## 外部参考

- CrowdStrike Falcon API 文档
- NIST SP 800-61 修订版 2
- SANS IR 运行手册
