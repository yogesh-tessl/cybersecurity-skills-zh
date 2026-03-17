# API参考：OT管道安全评估代理

## 依赖

| 库 | 版本 | 用途 |
|---------|---------|---------|
| (仅标准库) | Python 3.8+ | 基于Socket的OT端口扫描、JSON处理 |

## CLI用法

```bash
python scripts/agent.py \
  --targets 10.10.1.1 10.10.1.2 \
  --controls-data /assessments/conduit_controls.json \
  --output-dir /reports/
```

## 函数

### `scan_ot_ports(target, timeout) -> list`
对9个OT协议端口进行TCP连接扫描（Modbus 502、S7comm 102、OPC UA 4840等）。

### `assess_conduit_controls(responses) -> list`
评估8个IEC 62443对齐的管道控制：跳板服务器、MFA、会话录制、分段、加密。

### `compute_conduit_risk_score(control_results, open_ports) -> dict`
计算风险分数（0-100），对暴露的OT端口和缺失的控制措施进行扣分。

### `generate_report(targets, responses) -> dict`
包含端口扫描、控制评估和风险评分的完整评估。

## 扫描的OT协议

| 端口 | 协议 |
|------|----------|
| 502 | Modbus TCP |
| 102 | S7comm（西门子） |
| 44818 | EtherNet/IP |
| 20000 | DNP3 |
| 4840 | OPC UA |
| 47808 | BACnet |

## 检查的IEC 62443控制措施

| ID | 控制措施 | IEC参考 |
|----|---------|---------|
| C-01 | OT访问需要跳板服务器 | SR 5.1 |
| C-02 | 管道入口强制MFA | SR 1.1 |
| C-05 | IT/OT分段 | SR 5.1 |
| C-06 | 管道边界的协议感知防火墙 | SR 5.2 |

## 输出模式

```json
{
  "summary": {"controls_implemented": 6, "controls_total": 8},
  "targets": [{"host": "10.10.1.1", "open_ot_ports": [{"port": 502, "protocol": "Modbus TCP"}]}]
}
```
