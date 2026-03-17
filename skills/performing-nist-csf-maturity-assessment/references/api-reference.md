# API 参考：执行 NIST CSF 成熟度评估

## 使用的库
- **csv**：解析和生成评估 CSV 文件
- **pathlib**：文件操作

## CLI 接口
```
python agent.py assess --csv assessment_responses.csv
python agent.py gaps --csv assessment_responses.csv
python agent.py template [--output template.csv]
python agent.py executive --csv assessment_responses.csv
```

## 核心函数

### `assess_from_csv(assessment_file)` — 计算成熟度得分
对每个 NIST CSF 功能（识别、保护、检测、响应、恢复）评分。
计算整体成熟度等级（1-4 量表）及与目标的差距。

### `generate_gap_analysis(assessment_file)` — 优先级差距报告
分类差距：HIGH（差距 >=2）、MEDIUM（>=1）、LOW（<1）。

### `create_assessment_template(output_file)` — 生成空白评估 CSV
生成包含所有 23 个 CSF 类别、得分/目标/证据列的 CSV。

### `generate_executive_summary(assessment_file)` — 管理层报告

## NIST CSF 功能与类别（共 23 个）
| 功能 | 类别 |
|------|------|
| IDENTIFY（识别） | ID.AM, ID.BE, ID.GV, ID.RA, ID.RM, ID.SC |
| PROTECT（保护） | PR.AC, PR.AT, PR.DS, PR.IP, PR.MA, PR.PT |
| DETECT（检测） | DE.AE, DE.CM, DE.DP |
| RESPOND（响应） | RS.RP, RS.CO, RS.AN, RS.MI, RS.IM |
| RECOVER（恢复） | RC.RP, RC.IM, RC.CO |

## 成熟度等级
| 等级 | 名称 | 描述 |
|------|------|------|
| 1 | 部分（Partial） | 未正式化 |
| 2 | 风险知情（Risk Informed） | 已批准但非全组织范围 |
| 3 | 可重复（Repeatable） | 以政策形式正式表达 |
| 4 | 自适应（Adaptive） | 持续改进 |

## 依赖
无外部包 — 仅使用 Python 标准库。
