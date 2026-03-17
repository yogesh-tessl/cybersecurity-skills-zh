# S7comm协议安全分析 — API参考

## pyshark库

pyshark是TShark（Wireshark CLI）的Python封装，用于数据包分析。

### 加载S7comm流量
```python
import pyshark
cap = pyshark.FileCapture("traffic.pcap", display_filter="s7comm")
for pkt in cap:
    s7_layer = pkt.s7comm
    print(s7_layer.rosctr, s7_layer.param_func)
cap.close()
```

### 关键S7comm层字段

| 字段 | 描述 |
|------|------|
| `s7comm.rosctr` | PDU类型: 1=Job, 2=Ack, 3=Ack-Data, 7=Userdata |
| `s7comm.param_func` | 功能码（十六进制） |
| `s7comm.error_class` | 错误类别（0 = 无错误） |
| `s7comm.error_code` | 具体错误码 |
| `s7comm.param_data` | 参数数据有效载荷 |

## S7comm功能码

| 代码 | 名称 | 风险等级 |
|------|------|---------|
| 0x04 | 读取变量 | 低 — 读取过程数据 |
| 0x05 | 写入变量 | 高 — 修改PLC内存 |
| 0x28 | 建立通信 | 低 — 会话初始化 |
| 0x29 | PLC运行 | 严重 — 启动PLC执行 |
| 0x1a | PLC停止 | 严重 — 停止PLC执行 |
| 0xf0 | 用户数据 | 中 — 诊断/编程 |

## S7comm协议概述

S7comm运行于ISO-on-TCP（RFC 1006）的端口102上。协议栈:
1. TCP连接到端口102
2. TPKT报头（RFC 1006）
3. COTP面向连接传输（ISO 8073）
4. S7comm PDU

### 安全关注点
- S7comm中没有内置认证（S7comm-Plus之前的版本）
- 流量无加密
- 写入操作可以修改PLC逻辑和过程值
- 停止/运行命令可以停止工业过程

## 检测模式

### 未授权访问
多个唯一源IP连接到单个PLC（> 3个源）表示可能存在未授权访问。

### 暴力破解
来自单个源、超过阈值数量的重复错误响应（error_class != 0）来自PLC。

### 危险操作
任何write_var、run或stop功能码都应被标记，并与授权变更窗口相关联。

## 输出模式

```json
{
  "report": "s7comm_protocol_security_analysis",
  "total_s7_packets": 1500,
  "total_findings": 8,
  "severity_summary": {"critical": 2, "high": 5, "medium": 1},
  "traffic_patterns": {"function_distribution": {"read_var": 1200, "write_var": 50}},
  "findings": [{"type": "dangerous_operation_stop", "severity": "critical"}]
}
```

## CLI用法

```bash
python agent.py --pcap capture.pcap --brute-threshold 10 --output report.json
```
