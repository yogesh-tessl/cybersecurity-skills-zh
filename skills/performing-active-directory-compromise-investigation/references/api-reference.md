# Active Directory 攻陷调查 - API 参考

## Windows 安全事件 ID

| 事件 ID | 说明 | 攻陷指标 |
|---------|------|----------|
| 4662 | 访问目录服务对象 | DCSync（复制 GUID） |
| 4769 | 请求 Kerberos 服务票据 | Kerberoasting（RC4 加密） |
| 4768 | 请求 Kerberos TGT | 黄金票据（异常来源） |
| 4672 | 分配特殊权限 | 特权登录追踪 |
| 4624 | 成功登录 | 横向移动（类型 3） |
| 4648 | 显式凭据登录 | 哈希传递、PsExec |
| 4720 | 创建用户账号 | 持久化 |
| 4728 | 添加至全局组成员 | 权限提升 |
| 4732 | 添加至本地组成员 | 权限提升 |

## DCSync 检测

### 复制 GUID（事件 4662 ObjectType）

| GUID | 权限 |
|------|------|
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

当非 DC 账号以这些 GUID 触发事件 4662 时，表明发生了 DCSync 攻击（Mimikatz lsadump::dcsync）。

## Kerberoasting 检测

事件 4769 中服务账号的 `TicketEncryptionType = 0x17`（RC4-HMAC）。正常行为使用 AES（0x11 或 0x12）。用户账号对服务 SPN 发起 RC4 请求，表明正在进行离线破解尝试。

## 黄金票据检测

来自非域控制器 IP 的事件 4768 TGT 请求。离线伪造的黄金票据会显示来自工作站而非 DC 的 TGT 请求。

## 横向移动检测

- **类型 3 登录**（事件 4624，LogonType=3）：通过 SMB、WMI、PsExec 的网络登录
- **事件 4648**：显式凭据使用（runas、远程工具）
- 规律：来自同一来源的多个类型 3 登录指向不同目标

## 事件日志 JSON 格式

Agent 接受 JSON 导出格式的事件日志：
```json
[
  {
    "EventID": 4769,
    "TimeCreated": "2024-01-15T10:30:00Z",
    "EventData": {
      "TargetUserName": "svc_sql",
      "ServiceName": "MSSQLSvc/db01:1433",
      "TicketEncryptionType": "0x17"
    }
  }
]
```

从 PowerShell 导出：
```powershell
Get-WinEvent -LogName Security | ConvertTo-Json -Depth 5 > events.json
```

## 输出 Schema

```json
{
  "report": "ad_compromise_investigation",
  "total_events_analyzed": 50000,
  "total_findings": 15,
  "severity_summary": {"critical": 3, "high": 7, "medium": 5},
  "findings": [{"type": "dcsync_detected", "severity": "critical"}]
}
```

## CLI 用法

```bash
python agent.py --log events.json --output report.json
```
