# API 参考：检测端点上的无文件攻击

## 关键事件来源

| 来源 | 事件 ID | 检测内容 |
|------|---------|---------|
| PowerShell 脚本块 | 4104 | 恶意脚本内容 |
| Sysmon 进程创建 | 1 | 编码命令执行 |
| Sysmon CreateRemoteThread | 8 | 反射式 DLL 注入 |
| Sysmon WMI EventFilter | 19 | WMI 持久化 |
| Sysmon WMI EventConsumer | 20 | WMI 持久化 |
| Sysmon WMI 绑定 | 21 | WMI 持久化 |

## python-evtx 用法

```python
import Evtx.Evtx as evtx
with evtx.Evtx("PowerShell-Operational.evtx") as log:
    for record in log.records():
        xml = record.xml()
        # 解析事件 4104 ScriptBlockText
```

## 可疑 PowerShell 模式

```python
# 动态执行
r"Invoke-Expression|IEX\s*\("
# 反射式加载
r"System\.Reflection\.Assembly.*Load"
# 内存注入 API
r"VirtualAlloc|VirtualProtect|CreateThread"
# WMI 持久化
r"Register-WMI|__EventFilter|__EventConsumer"
# 编码命令
r"-enc\s|-encodedcommand\s"
```

## Splunk SPL - 无文件检测

```spl
index=powershell EventCode=4104
| where match(ScriptBlockText, "(?i)(Invoke-Expression|IEX|VirtualAlloc|FromBase64)")
| stats count by ScriptBlockText, Computer, UserID
```

## AMSI（反恶意软件扫描接口）

```powershell
# 启用 AMSI 日志记录
Set-MpPreference -EnableNetworkProtection Enabled
# 检查 AMSI 状态
Get-MpComputerStatus | Select AMServiceEnabled, AntispywareEnabled
```

## WMI 持久化检测

```powershell
# 列出 WMI 事件订阅
Get-WMIObject -Namespace root\Subscription -Class __EventFilter
Get-WMIObject -Namespace root\Subscription -Class __EventConsumer
Get-WMIObject -Namespace root\Subscription -Class __FilterToConsumerBinding
```

## CLI 用法

```bash
python agent.py --ps-log PowerShell-Operational.evtx
python agent.py --sysmon-log Sysmon.evtx --check-wmi --check-injection
```
