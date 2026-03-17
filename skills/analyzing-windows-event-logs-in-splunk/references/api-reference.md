# API 参考：在 Splunk 中分析 Windows 事件日志

## splunk-sdk 连接

```python
import splunklib.client as client
service = client.connect(host="splunk", port=8089, username="admin", password="pass")
```

## 关键 Windows Security Event ID

| EventCode | 描述 | ATT&CK 技术 |
|-----------|-------------|-------------------|
| 4624 | 登录成功 | T1078 |
| 4625 | 登录失败 | T1110 |
| 4648 | 显式凭据登录 | T1078 |
| 4672 | 分配特殊权限 | T1134 |
| 4688 | 新进程已创建 | T1059 |
| 4698 | 计划任务已创建 | T1053.005 |
| 4720 | 用户账户已创建 | T1136.001 |
| 4732 | 成员已添加到安全组 | T1098 |
| 4768 | Kerberos TGT 请求 | T1558 |
| 4769 | Kerberos 服务票据 | T1558.003 |

## 关键 Sysmon Event ID

| EventCode | 描述 |
|-----------|-------------|
| 1 | 进程创建（完整命令行、哈希） |
| 3 | 网络连接 |
| 7 | 镜像加载（DLL） |
| 10 | 进程访问（LSASS 凭据转储） |
| 11 | 文件创建 |
| 13 | 注册表值设置 |
| 22 | DNS 查询 |

## 登录类型（Logon Types）

| 类型 | 描述 | 场景 |
|------|-------------|---------|
| 2 | 交互式 | 本地控制台登录 |
| 3 | 网络 | SMB、WMI、PowerShell Remoting |
| 7 | 解锁 | 工作站解锁 |
| 9 | 新凭据 | runas /netonly |
| 10 | 远程交互式 | RDP 登录 |

## SPL 检测模式

```spl
# 暴力破解检测
index=wineventlog EventCode=4625 | stats count by src_ip | where count > 20

# Kerberoasting（T1558.003）
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where ServiceName != "krbtgt"

# DCSync 检测（T1003.006）
index=wineventlog EventCode=4662
| where ObjectType="*domainDNS*"
| search Properties="*Replicating Directory Changes*"
```

### 参考资料

- splunk-sdk: https://pypi.org/project/splunk-sdk/
- Splunk CIM: https://docs.splunk.com/Documentation/CIM/latest/User/Overview
- Windows 安全日志百科: https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/
