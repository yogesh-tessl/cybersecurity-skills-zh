# API 参考：执行 SIEM 日志源接入

## 使用的库
- **socket**：测试 Syslog 到 SIEM 采集器的连通性（UDP/TCP）
- **re**：通过模式匹配检测日志格式
- **pathlib**：读取日志样本文件

## CLI 接口
```
python agent.py detect --file sample.log
python agent.py validate --host siem.corp.com [--port 514] [--protocol udp|tcp]
python agent.py parse-config --format syslog_rfc3164 --source-type firewall_logs
python agent.py checklist --source "Palo Alto FW" --format syslog_rfc3164 --siem-host siem.corp.com
```

## 核心函数

### `detect_log_format(sample_file)` — 自动检测日志格式
可识别：syslog RFC 3164/5424、CEF、LEEF、JSON、CSV、Windows Event、Apache combined。

### `validate_syslog_connectivity(host, port, protocol)` — 测试 SIEM 采集器
通过 UDP 或 TCP 发送测试 Syslog 消息，验证端口可达性。

### `generate_parsing_config(log_format, source_type)` — 生成解析规则
为 Splunk（props.conf/transforms.conf）和 Elastic（Filebeat/Logstash）生成配置。

### `create_onboarding_checklist(...)` — 10 步接入工作流
涵盖：样本采集、格式验证、连通性检测、解析配置、关联规则、文档记录。

## 支持的日志格式
| 格式 | 模式标识 |
|--------|------------------|
| syslog_rfc3164 | `<PRI>Mon DD HH:MM:SS` |
| syslog_rfc5424 | `<PRI>VER YYYY-MM-DDT` |
| CEF | `CEF:0\|` |
| LEEF | `LEEF:1.0\|` |
| JSON | `{...}` |
| Apache combined | IP - - [timestamp] "METHOD" |

## 依赖
无外部包 — 仅使用 Python 标准库。
