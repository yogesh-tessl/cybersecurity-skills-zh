# 横向移动检测 API 参考

## 横向移动相关 Windows 事件 ID

| 事件 ID | 日志 | 重要性 |
|----------|-----|-------------|
| 4624（类型 3） | Security | 网络登录（SMB、PsExec） |
| 4624（类型 10） | Security | RDP 登录 |
| 4625 | Security | 登录失败 |
| 4648 | Security | 使用显式凭据（RunAs） |
| 4672 | Security | 分配管理员权限 |
| 4768 | Security | Kerberos TGT 请求 |
| 4769 | Security | Kerberos 服务票证 |
| 4776 | Security | NTLM 凭据验证 |
| 7045 | System | 安装了新服务（PsExec） |

## 横向移动相关 Zeek 日志文件

| 日志 | 内容 |
|-----|---------|
| `conn.log` | 所有连接（过滤内部对内部） |
| `smb_mapping.log` | SMB 共享访问 |
| `smb_files.log` | SMB 文件操作 |
| `dce_rpc.log` | DCE/RPC 调用（PsExec、WMI） |
| `kerberos.log` | Kerberos 票证操作 |
| `ntlm.log` | NTLM 身份验证事件 |
| `rdp.log` | RDP 连接元数据 |

## Zeek 脚本——横向移动检测

```zeek
event connection_established(c: connection) {
    if (Site::is_local_addr(c$id$orig_h) && Site::is_local_addr(c$id$resp_h)) {
        if (c$id$resp_p == 445/tcp || c$id$resp_p == 3389/tcp || c$id$resp_p == 5985/tcp) {
            NOTICE([
                $note=LateralMovement::Suspicious,
                $conn=c,
                $msg=fmt("Lateral: %s -> %s:%s", c$id$orig_h, c$id$resp_h, c$id$resp_p)
            ]);
        }
    }
}
```

## Splunk SPL——横向移动查询

```spl
# 单一来源访问多台主机
index=wineventlog EventCode=4624 LogonType=3
| stats dc(ComputerName) as targets values(ComputerName) as hosts by SourceIP Account_Name
| where targets > 5

# PsExec 检测（服务安装后网络登录）
index=wineventlog EventCode=7045 ServiceName="PSEXESVC"
| table _time ComputerName ServiceName ServiceFileName AccountName

# 哈希传递（无先前类型 10 登录的 NTLM 类型 3）
index=wineventlog EventCode=4624 LogonType=3 AuthenticationPackageName=NTLM
| stats count by SourceIP ComputerName Account_Name
```

## python-evtx——解析 EVTX 文件

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml = record.xml()
        if "<EventID>4624</EventID>" in xml:
            print(record.timestamp(), xml)
```

## MITRE ATT&CK 横向移动（TA0008）

| 技术 | ID | 检测方法 |
|-----------|-------|-----------|
| 远程服务：SMB | T1021.002 | 端口 445 + 7045 事件 |
| 远程服务：RDP | T1021.001 | 端口 3389 + 4624 类型 10 |
| 远程服务：WinRM | T1021.006 | 端口 5985/5986 |
| 横向工具转移 | T1570 | SMB 文件操作 |
| 哈希传递 | T1550.002 | 来自工作站的 NTLM 类型 3 |
