# 检测可疑 PowerShell 执行——API 参考

## Windows PowerShell 事件日志

### 事件 ID
| 事件 ID | 日志 | 描述 |
|---------|------|------|
| 4104 | PowerShell/Operational | 脚本块日志记录 |
| 4103 | PowerShell/Operational | 模块日志记录 |
| 800 | PowerShell | 管道执行详情 |
| 400 | PowerShell | 引擎生命周期（启动） |
| 403 | PowerShell | 引擎生命周期（停止） |

### 脚本块日志查询
```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-PowerShell/Operational'
    Id = 4104
} -MaxEvents 100
```

### 事件 4104 属性
| 索引 | 字段 | 描述 |
|------|------|------|
| 0 | MessageNumber | 块序列号 |
| 1 | MessageTotal | 脚本总块数 |
| 2 | ScriptBlockText | 实际脚本内容 |
| 3 | ScriptBlockId | 脚本唯一 ID |
| 4 | Path | 脚本文件路径 |

## 可疑 PowerShell 模式

### 执行策略绕过
```powershell
powershell -ExecutionPolicy Bypass -File script.ps1
powershell -ep bypass -nop -w hidden -enc <base64>
```

### 常见混淆技术
| 技术 | 示例 |
|------|------|
| 字符串拼接 | `"Inv"+"oke-Ex"+"pression"` |
| 变量替换 | `${I\`nv\`oke-\`Ex\`pression}` |
| 编码命令 | `-enc SQBuAHYAbwBrAGUALQA...` |
| 字符数组 | `[char[]]@(73,69,88) -join ''` |

## Sigma 检测规则

### 可疑 PowerShell 命令行
```yaml
title: Suspicious PowerShell Invocation
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        CommandLine|contains:
            - '-enc'
            - '-EncodedCommand'
            - 'FromBase64String'
            - 'DownloadString'
            - 'Invoke-Expression'
    condition: selection
level: high
```

## AMSI（反恶意软件扫描接口）

### AMSI 扫描函数
```c
HRESULT AmsiScanBuffer(
    HAMSICONTEXT amsiContext,
    PVOID buffer,
    ULONG length,
    LPCWSTR contentName,
    HAMSISESSION amsiSession,
    AMSI_RESULT *result
);
```

### AMSI 结果值
| 值 | 含义 |
|----|------|
| 0 | 干净 |
| 1 | 未检测到 |
| 16384 | 被管理员阻止 |
| 32768 | 检测到（恶意软件） |

## Microsoft Defender ATP API

### 高级狩猎查询
```http
POST https://api.security.microsoft.com/api/advancedqueries/run
Authorization: Bearer {token}

{
  "Query": "DeviceProcessEvents | where FileName == 'powershell.exe' | where ProcessCommandLine has_any('encodedcommand','downloadstring','invoke-expression') | project Timestamp, DeviceName, ProcessCommandLine | take 100"
}
```
