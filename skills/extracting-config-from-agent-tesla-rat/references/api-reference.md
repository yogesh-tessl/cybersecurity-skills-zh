# API 参考：Agent Tesla RAT 配置提取

## Agent Tesla 概述
- **类型**：.NET RAT / 信息窃取程序
- **数据泄露**：SMTP、FTP、Telegram、HTTP POST
- **功能**：键盘记录、剪贴板监控、截屏、凭据窃取

## 字符串提取

### Python ASCII 字符串正则
```python
re.finditer(rb'[\x20-\x7e]{6,}', binary_data)
```

### 宽字符字符串（UTF-16LE）
```python
re.finditer(rb'(?:[\x20-\x7e]\x00){6,}', binary_data)
```

## 配置指标

### SMTP 数据泄露
| 字段 | 模式 |
|------|------|
| 服务器 | `smtp.gmail.com`、`smtp.yandex.com` |
| 端口 | 587、465、25 |
| 邮箱 | `[\w.+-]+@[\w-]+\.[\w.]+` |
| 密码 | Base64 或 XOR 编码 |

### FTP 数据泄露
| 字段 | 模式 |
|------|------|
| 服务器 | `ftp.\w+\.\w+` |
| URI | `ftp://user:pass@host/path` |

### Telegram Bot
| 字段 | 模式 |
|------|------|
| Bot Token | `\d{8,12}:[A-Za-z0-9_-]{35}` |
| Chat ID | `\d{9,13}` |
| API URL | `api.telegram.org/bot{token}/sendDocument` |

## .NET 反编译

### dnSpy
```bash
# 在 dnSpy 中打开样本
# 导航到命名空间：AgentTesla / WebMonitor / 等
# 在静态字段中查找硬编码凭据
```

### ILSpy / dotPeek
用于配置提取的备选 .NET 反编译器。

## YARA 规则

```yara
rule AgentTesla {
    meta:
        description = "Agent Tesla keylogger/RAT"
    strings:
        $smtp = "SmtpPort" ascii wide
        $hook = "KeyboardHook" ascii wide
        $clip = "GetClipboardData" ascii wide
        $ns1 = "AgentTesla" ascii
        $ns2 = "WebMonitor" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them
}
```

## 文件哈希

### Python hashlib
```python
import hashlib
sha256 = hashlib.sha256(open(path, 'rb').read()).hexdigest()
```

## VirusTotal API — 样本查询
```http
GET https://www.virustotal.com/api/v3/files/{sha256}
x-apikey: {API_KEY}
```

### 响应字段
| 字段 | 说明 |
|------|------|
| `data.attributes.popular_threat_classification` | 恶意软件家族 |
| `data.attributes.last_analysis_stats` | 杀毒软件检测数量 |
| `data.attributes.sandbox_verdicts` | 沙箱分析结果 |

## 沙箱分析
- **ANY.RUN**：交互式分析
- **Hybrid Analysis**：自动化报告
- **Joe Sandbox**：深度行为分析
