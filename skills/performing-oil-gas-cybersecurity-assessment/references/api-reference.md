# API参考 — 执行石油和天然气网络安全评估

## 使用的库
- **csv**: 解析资产清单和合规问卷
- **pathlib**: 文件操作

## CLI接口
```
python agent.py network --assets ot_inventory.csv
python agent.py compliance --csv iec62443_assessment.csv
python agent.py safety --assets ot_inventory.csv
python agent.py report --assets ot_inventory.csv [--compliance-csv iec62443.csv]
```

## 核心函数

### `assess_network_segmentation(asset_file)` — Purdue模型区域验证
根据预期Purdue级别位置检查资产。标记区域不匹配和缺失DMZ。

### `assess_iec62443_compliance(assessment_csv)` — IEC 62443安全级别评估
按区域比较已达到与目标安全级别（SL1-SL4）。

### `assess_safety_systems(asset_file)` — SIS/ESD安全态势
标记严重问题: SIS网络连接、启用远程访问、与过程共享控制器。

### `generate_assessment_report(...)` — 综合行业评估报告

## OT资产类别
| 类型 | 关键性 | Purdue级别 |
|------|-------|-----------|
| SCADA | 关键 | 2级 |
| DCS | 关键 | 1-2级 |
| SIS | 关键 | 0-1级 |
| PLC/RTU | 高 | 1级 |
| HMI | 高 | 2级 |
| 历史服务器 | 中 | 3级 |

## 参考框架
- IEC 62443（工业自动化安全）
- NIST CSF（网络安全框架）
- API 1164（管道SCADA安全）
- IEC 61511（安全仪表系统）

## 依赖
无外部包——仅使用Python标准库。
