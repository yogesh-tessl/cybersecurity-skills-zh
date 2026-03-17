# API 参考：SOC 指标与 KPI 跟踪代理

## 概述

自动从 Splunk ES 采集 SOC 绩效指标（MTTD、MTTR、告警质量、分析师生产力），并生成综合报告。

## 依赖项

| 包名 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | Splunk REST API 通信 |

## CLI 用法

```bash
python agent.py --splunk-url https://splunk:8089 --username admin --password <pass> --output report.json
```

## 参数说明

| 参数 | 是否必填 | 默认值 | 说明 |
|----------|----------|---------|-------------|
| `--splunk-url` | 否 | `https://localhost:8089` | Splunk 管理 URL |
| `--username` | 否 | `admin` | Splunk 用户名 |
| `--password` | 是 | - | Splunk 密码 |
| `--output` | 否 | `soc_metrics_report.json` | 输出文件路径 |

## 核心函数

### `authenticate_splunk(base_url, username, password)`
向 Splunk REST API 进行身份认证，返回包含会话密钥的授权请求头。

### `run_splunk_search(base_url, headers, query, earliest, latest)`
执行 Splunk SPL 搜索，轮询等待完成，并返回解析后的 JSON 结果。

### `collect_mttd_metrics(base_url, headers)`
查询 Splunk ES 显著事件，按紧急程度计算平均检测时间。

### `collect_mttr_metrics(base_url, headers)`
查询已解决事件，按紧急程度计算平均响应时间。

### `collect_alert_quality(base_url, headers)`
计算真报率、误报率和信噪比。

### `collect_analyst_productivity(base_url, headers)`
衡量每位分析师每日解决的告警数和平均分诊时间。

### `generate_report(mttd, mttr, quality, productivity)`
将所有采集到的指标格式化为可读的 SOC 绩效报告。

## 输出模式

```json
{
  "generated_at": "ISO-8601 时间戳",
  "mttd_metrics": [{"urgency": "...", "avg_mttd_min": "..."}],
  "mttr_metrics": [{"urgency": "...", "avg_mttr_hours": "..."}],
  "alert_quality": [{"total": "...", "tp_rate": "...", "fp_rate": "..."}],
  "analyst_productivity": [{"owner": "...", "alerts_per_day": "..."}]
}
```

## 使用的 Splunk API 端点

| 端点 | 方法 | 用途 |
|----------|--------|---------|
| `/services/auth/login` | POST | 身份认证 |
| `/services/search/jobs` | POST | 创建搜索任务 |
| `/services/search/jobs/{sid}` | GET | 轮询搜索状态 |
| `/services/search/jobs/{sid}/results` | GET | 获取结果 |
