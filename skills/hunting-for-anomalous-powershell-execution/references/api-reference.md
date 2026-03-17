# 狩猎异常 PowerShell 执行——API 参考

## Windows 事件日志 ID

| 事件 ID | 日志来源 | 描述 |
|---------|---------|------|
| 4104 | Microsoft-Windows-PowerShell/Operational | 脚本块日志——完整去混淆脚本文本 |
| 4103 | Microsoft-Windows-PowerShell/Operational | 模块日志——管道执行详情 |
| 4688 | Security | 带命令行审计的进程创建 |
| 800 | Windows PowerShell | 管道执行（经典日志） |

## 事件 4104 XML 字段

| 字段 | 路径 | 描述 |
|------|------|------|
| ScriptBlockText | EventData/Data[@Name='ScriptBlockText'] | 完整脚本块内容 |
| ScriptBlockId | EventData/Data[@Name='ScriptBlockId'] | 链接多部分块的 GUID |
| MessageNumber | EventData/Data[@Name='MessageNumber'] | 分割块的部分编号 |
| MessageTotal | EventData/Data[@Name='MessageTotal'] | 分割块的总部分数 |
| Path | EventData/Data[@Name='Path'] | 脚本文件路径（如适用） |

## AMSI 绕过指标

| 指标 | 上下文 |
|------|--------|
| `System.Management.Automation.AmsiUtils` | 通过反射访问 AMSI 内部 |
| `amsiInitFailed` | 设置 AMSI 初始化标志以绕过扫描 |
| `AmsiScanBuffer` | 修补扫描缓冲区函数 |
| `amsi.dll` | 直接操纵 DLL |
| `VirtualProtect` | 更改内存保护以修补 AMSI |
| `Marshal::Copy` | 覆盖内存中的 AMSI 函数字节 |

## 可疑 PowerShell 关键词

| 关键词 | 类别 |
|--------|------|
| `Invoke-Mimikatz` | 凭据转储 |
| `Invoke-Kerberoast` | 凭据访问 |
| `Invoke-ShellCode` | 代码注入 |
| `Invoke-ReflectivePEInjection` | 进程注入 |
| `PowerView` | Active Directory 枚举 |
| `SharpHound` / `BloodHound` | AD 攻击路径映射 |
| `Rubeus` | Kerberos 票据操纵 |
| `Out-Minidump` | LSASS 内存转储 |

## 下载器（Download Cradle）模式

| 模式 | 示例 |
|------|------|
| `Net.WebClient` | `(New-Object Net.WebClient).DownloadString(...)` |
| `Invoke-WebRequest` | `IWR -Uri http://... -OutFile ...` |
| `DownloadString` | `$wc.DownloadString('http://...')` |
| `Start-BitsTransfer` | `Start-BitsTransfer -Source http://...` |
| `Invoke-RestMethod` | `IRM http://... \| IEX` |

## 混淆指标

| 模式 | 描述 |
|------|------|
| `-EncodedCommand` / `-enc` | Base64 编码的 PowerShell 命令 |
| `IEX` / `Invoke-Expression` | 动态执行字符串内容 |
| `[Convert]::FromBase64String` | 脚本中的 Base64 解码 |
| `-join [char[]]` | 字符数组拼接混淆 |
| `.Replace()` 链式调用 | 用于关键词规避的字符串替换 |

## python-evtx 库使用方法

```python
import Evtx.Evtx as evtx
from lxml import etree

with evtx.Evtx("PowerShell-Operational.evtx") as log:
    for record in log.records():
        xml = record.xml()
        root = etree.fromstring(xml.encode("utf-8"))
        # 提取 EventID、EventData 字段
```

## CLI 使用方法

```bash
# 在 EVTX 文件中狩猎可疑 PowerShell
python agent.py --evtx /path/to/PowerShell-Operational.evtx

# 限制解析的事件数
python agent.py --evtx logs.evtx --max-events 5000

# 将报告保存为 JSON
python agent.py --evtx logs.evtx --output hunt_report.json
```

## 脚本块日志的组策略设置

```
计算机配置 > 管理模板 > Windows 组件
  > Windows PowerShell > 启用 PowerShell 脚本块日志记录
    -> 已启用
    -> 记录脚本块调用开始/停止事件：已勾选
```

## 外部参考

- [Splunk：使用脚本块日志狩猎恶意 PowerShell](https://www.splunk.com/en_us/blog/security/hunting-for-malicious-powershell-using-script-block-logging.html)
- [block-parser：PowerShell 脚本块日志解析器](https://github.com/matthewdunwoody/block-parser)
- [Windows 取证工件：EVTX 4104](https://github.com/Psmths/windows-forensic-artifacts/blob/main/execution/evtx-4104-script-block-logging.md)
- [Elastic：通过 PowerShell 检测规则绕过 AMSI](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_amsi_bypass_powershell)
