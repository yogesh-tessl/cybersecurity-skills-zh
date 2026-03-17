# API 参考：使用 Splunk 检测横向移动

## 关键横向移动技术

| 技术 | MITRE ID | 事件来源 |
|------|----------|---------|
| 哈希传递（Pass-the-Hash） | T1550.002 | 事件 4624 Logon_Type=3 NTLM |
| PSExec | T1569.002 | Sysmon 事件 1（PSEXESVC.exe） |
| WMI 远程执行 | T1047 | Sysmon 事件 1（wmiprvse.exe） |
| RDP 枢转 | T1021.001 | 事件 4624 Logon_Type=10 |
| SMB/管理共享 | T1021.002 | 网络日志 dest_port=445 |
| WinRM | T1021.006 | Sysmon 事件 1（wsmprovhost.exe） |

## Splunk SPL 语法

```spl
# 哈希传递检测
index=wineventlog EventCode=4624 Logon_Type=3
| where Authentication_Package="NTLM" AND Logon_Process="NtLmSsp"
| where NOT match(Source_Network_Address, "^(127\\.0\\.0\\.1|::1|-)")
| stats count dc(Computer) as target_count values(Computer) as targets by Source_Network_Address Account_Name
| where target_count > 3

# PSExec 检测
index=sysmon EventCode=1
| where ParentImage="*\\services.exe" AND Image="*\\PSEXESVC.exe"
```

## splunklib Python SDK

```python
import splunklib.client as client
import splunklib.results as results

service = client.connect(host="splunk", port=8089, token="...")
job = service.jobs.create("search index=wineventlog EventCode=4624")
for result in results.JSONResultsReader(job.results(output_mode="json")):
    print(result)
```

## Windows 登录类型

| 类型 | 描述 |
|------|------|
| 2 | 交互式（控制台） |
| 3 | 网络（SMB、PSExec） |
| 7 | 解锁 |
| 10 | 远程交互（RDP） |

## CLI 用法

```bash
python agent.py --generate-queries
python agent.py --generate-queries --techniques pass_the_hash psexec_execution
python agent.py --parse-results splunk_output.json
```
