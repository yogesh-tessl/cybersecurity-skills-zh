# API 参考 — 在 SIEM 中执行误报减少

## 使用的库
- **csv**：解析 SIEM 告警导出文件（Splunk、QRadar、Sentinel）
- **collections.Counter**：按规则、来源、严重程度汇总告警模式

## CLI 接口
```
python agent.py analyze --csv alerts.csv [--threshold 5]
python agent.py tune --csv alerts.csv
python agent.py simulate --csv alerts.csv [--disable-rules "规则A" "规则B"] [--whitelist-sources 10.0.0.1]
```

## 核心函数

### `analyze_alerts(csv_file, threshold)` — 识别误报模式
解析告警 CSV，计算每条规则的误报率，识别超过阈值的嘈杂规则。
返回：总告警数、误报数/误报率、按误报率排序的嘈杂规则、主要误报来源。

### `generate_tuning_recommendations(csv_file)` — 创建调优行动计划
将误报率映射为操作：DISABLE（>=90%）、ADD_WHITELIST（>=70%）、TUNE_THRESHOLD（>=50%）、REVIEW（<50%）。

### `simulate_tuning_impact(csv_file, rules_to_disable, sources_to_whitelist)` — 模拟调优变更
计算应用规则禁用和来源白名单后的告警量减少和新误报率。

## 预期 CSV 列
- `rule_name` / `Rule` / `alert_name`：检测规则标识符
- `src_ip` / `source_ip` / `Source`：来源 IP 地址
- `status` / `Status` / `disposition`：告警处置（false_positive、fp、closed_fp、benign）
- `severity` / `Severity`：告警严重程度

## 误报状态关键词
`false_positive`、`fp`、`closed_fp`、`benign`

## 依赖项
无外部包——仅使用 Python 标准库。
