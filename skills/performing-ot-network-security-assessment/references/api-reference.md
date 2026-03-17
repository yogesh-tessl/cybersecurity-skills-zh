# API参考 — 执行OT网络安全评估

## 使用的库
- **csv**: 解析资产清单和防火墙规则导出
- **subprocess**: 执行nmap进行OT协议扫描
- **xml.etree.ElementTree**: 解析nmap XML输出

## CLI接口
```
python agent.py assets --csv ot_inventory.csv
python agent.py segmentation --csv firewall_rules.csv
python agent.py protocols --subnet 192.168.1.0/24
python agent.py report --assets inventory.csv [--firewall fw_rules.csv]
```

## 核心函数

### `assess_asset_inventory(csv_file)` — Purdue模型区域分析
按Purdue级别对资产分组。标记生命周期终止和未知固件。

### `assess_network_segmentation(csv_file)` — 防火墙规则审计
检测: 直接IT到OT访问（严重），允许任意协议规则（高危）。

### `scan_ot_protocols(target_subnet)` — OT协议发现
扫描端口: 102 (S7), 502 (Modbus), 4840 (OPC-UA), 44818 (EtherNet/IP),
47808 (BACnet), 20000 (DNP3)。

### `generate_assessment_report(...)` — 综合报告

## OT协议端口
| 端口 | 协议 | 用途 |
|------|------|------|
| 102 | S7Comm | 西门子S7 PLC |
| 502 | Modbus TCP | 工业自动化 |
| 4840 | OPC-UA | 工业数据交换 |
| 44818 | EtherNet/IP | Allen-Bradley PLC |
| 47808 | BACnet | 楼宇自动化 |
| 20000 | DNP3 | SCADA/电力 |

## 依赖
系统: nmap（可选，用于协议扫描）
无需Python外部包。
