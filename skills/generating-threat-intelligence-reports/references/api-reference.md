# API 参考：威胁情报报告生成 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| jinja2 | >=3.1 | 报告生成的模板渲染 |

## CLI 用法

```bash
python scripts/agent.py \
  --type operational \
  --data /cases/intel_data.json \
  --output-dir /cases/reports/ \
  --output report_meta.json
```

## 报告类型

| 类型 | 受众 | 长度 | 频率 |
|------|------|------|------|
| strategic（战略） | C 级高管、董事会、风险委员会 | 1-3 页 | 每月/每季度 |
| operational（操作） | CISO、安全总监、IR 负责人 | 3-8 页 | 每周 |
| tactical（战术） | SOC 分析师、威胁猎手 | 1-2 页 | 每日/按需 |
| flash（闪报） | 所有安全人员 | 最多 1 页 | 紧急/按需 |

## 函数

### `confidence_label(level) -> str`
将置信度级别映射到 ICD 203 语言："high" -> "我们以高置信度评估"，"medium" -> "我们评估"，"low" -> "证据表明"。

### `render_report(report_type, data) -> str`
使用提供的数据字典渲染 Jinja2 模板。为日期、组织、TLP 设置默认值。

### `validate_report_data(report_type, data) -> list`
验证各报告类型的必填字段。返回错误字符串列表。

### `quality_check(rendered) -> list`
检查渲染报告：最小长度、TLP 标记存在性、无限定词的置信度声明。

### `generate_report(report_type, data_path, output_dir) -> dict`
完整流水线：加载 JSON 数据、验证、渲染模板、运行质量检查、保存 Markdown 输出。

## TLP 级别

| 级别 | 共享范围 |
|------|---------|
| RED | 仅限指名接收者 |
| AMBER+STRICT | 仅限组织内部 |
| AMBER | 组织及可信合作伙伴 |
| GREEN | 社区范围（ISAC、行业同行） |
| CLEAR | 公开分发 |

## 输入数据结构（操作报告示例）

```json
{
  "title": "APT29 针对金融行业的活动",
  "tlp": "AMBER",
  "org": "安全运营中心",
  "executive_summary": ["APT29 正在积极针对金融机构..."],
  "adversary": {
    "name": "APT29 / Cozy Bear",
    "motivation": "间谍活动",
    "sophistication": "高级",
    "target_sectors": ["金融", "政府"]
  },
  "ttps": [{"tactic": "初始访问", "technique_id": "T1566.001", "name": "鱼叉式网络钓鱼", "observed": "2025-03-01"}],
  "key_judgments": [{"confidence": "high", "statement": "APT29 将继续针对...", "evidence": "..."}],
  "recommendations": [{"priority": "严重", "description": "...", "owner": "SOC", "timeframe": "24小时", "details": "..."}],
  "iocs": [{"type": "domain", "value": "evil[.]com", "context": "C2", "confidence": "high"}]
}
```

## 输出

Agent 生成两个文件：
1. `{type}_report_{date}.md` - 带 TLP 头部的渲染 Markdown 报告
2. `report_meta.json` - 包含验证错误和质量问题的元数据
