#!/usr/bin/env python3
"""使用 jinja2 进行基于模板报告的威胁情报报告生成 Agent。"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

try:
    from jinja2 import Environment, BaseLoader
except ImportError:
    sys.exit("需要 jinja2：pip install jinja2")

TLP_LEVELS = {
    "RED": "仅限指名接收者；不得在简报室外共享",
    "AMBER+STRICT": "仅限组织内部；不得与合作伙伴或子公司共享",
    "AMBER": "组织及有需要知情权的可信合作伙伴",
    "GREEN": "社区范围共享（ISAC 成员、行业同行）",
    "CLEAR": "公开分发；无限制",
}

CONFIDENCE_MAP = {
    "high": "我们以高置信度评估",
    "medium": "我们评估",
    "low": "证据表明",
}

REPORT_TEMPLATES = {
    "strategic": """
# {{ title }}
**TLP:{{ tlp }}** | {{ date }} | {{ org }}

## 执行摘要
{% for point in executive_summary %}
- {{ point }}
{% endfor %}

## 威胁态势概述
{{ threat_overview }}

## 业务影响评估
{{ impact_assessment }}

## 关键判断
{% for judgment in key_judgments %}
{{ loop.index }}. {{ confidence_label(judgment.confidence) }}，{{ judgment.statement }}
   - 证据：{{ judgment.evidence }}
{% endfor %}

## 建议战略行动
{% for action in recommendations %}
- **{{ action.priority }}**（{{ action.timeframe }}）：{{ action.description }}
{% endfor %}

## 情报缺口
{% for gap in intelligence_gaps %}
- {{ gap }}
{% endfor %}

---
分类：TLP:{{ tlp }} - {{ tlp_description }}
""",
    "operational": """
# {{ title }}
**TLP:{{ tlp }}** | {{ date }} | {{ org }}

## 执行摘要
{% for point in executive_summary %}
- {{ point }}
{% endfor %}

## 活跃活动分析
### 对手画像
- **名称**：{{ adversary.name }}
- **动机**：{{ adversary.motivation }}
- **复杂程度**：{{ adversary.sophistication }}
- **目标行业**：{{ adversary.target_sectors | join(', ') }}

### TTP（MITRE ATT&CK）
| 战术 | 技术 ID | 技术名称 | 观察时间 |
|------|---------|---------|---------|
{% for ttp in ttps %}
| {{ ttp.tactic }} | {{ ttp.technique_id }} | {{ ttp.name }} | {{ ttp.observed }} |
{% endfor %}

## 关键判断
{% for judgment in key_judgments %}
{{ loop.index }}. {{ confidence_label(judgment.confidence) }}，{{ judgment.statement }}
{% endfor %}

## 防御建议
{% for action in recommendations %}
### {{ action.priority }}：{{ action.description }}
- **责任方**：{{ action.owner }}
- **时限**：{{ action.timeframe }}
- **详情**：{{ action.details }}
{% endfor %}

## IOC 摘要
| 类型 | 值 | 背景 | 置信度 |
|------|-----|------|--------|
{% for ioc in iocs %}
| {{ ioc.type }} | {{ ioc.value }} | {{ ioc.context }} | {{ ioc.confidence }} |
{% endfor %}

---
分类：TLP:{{ tlp }} - {{ tlp_description }}
""",
    "tactical": """
# {{ title }}
**TLP:{{ tlp }}** | {{ date }} | {{ org }}

## 摘要
{{ summary }}

## 失陷指标
| 类型 | 值 | 背景 | 置信度 |
|------|-----|------|--------|
{% for ioc in iocs %}
| {{ ioc.type }} | `{{ ioc.value }}` | {{ ioc.context }} | {{ ioc.confidence }} |
{% endfor %}

## 检测规则
{% for rule in detection_rules %}
### {{ rule.name }}（{{ rule.format }}）
```
{{ rule.content }}
```
{% endfor %}

## MITRE ATT&CK 映射
{% for ttp in ttps %}
- **{{ ttp.technique_id }}** - {{ ttp.name }}：{{ ttp.description }}
{% endfor %}

## 修补指南
{% for patch in patches %}
- **{{ patch.cve }}**：{{ patch.description }}（{{ patch.severity }}）
{% endfor %}

---
分类：TLP:{{ tlp }} - {{ tlp_description }}
""",
    "flash": """
# 闪报：{{ title }}
**TLP:{{ tlp }}** | {{ date }} | 需要立即采取行动

## 正在发生什么
{{ what_is_happening }}

## 即时风险
{{ immediate_risk }}

## 立即需要做什么
{% for action in immediate_actions %}
{{ loop.index }}. {{ action }}
{% endfor %}

## 失陷指标
{% for ioc in iocs %}
- {{ ioc.type }}：`{{ ioc.value }}`
{% endfor %}

## 附加背景
{{ context }}

---
分类：TLP:{{ tlp }} - {{ tlp_description }}
分发时间：{{ date }}
""",
}


def confidence_label(level: str) -> str:
    """将置信度级别映射到 ICD 203 语言。"""
    return CONFIDENCE_MAP.get(level.lower(), "证据表明")


def render_report(report_type: str, data: dict) -> str:
    """从模板和数据渲染威胁情报报告。"""
    template_str = REPORT_TEMPLATES.get(report_type)
    if not template_str:
        raise ValueError(f"未知报告类型：{report_type}。可用类型：{list(REPORT_TEMPLATES.keys())}")

    data.setdefault("date", datetime.utcnow().strftime("%Y-%m-%d"))
    data.setdefault("org", "安全运营")
    data.setdefault("tlp", "AMBER")
    data["tlp_description"] = TLP_LEVELS.get(data["tlp"], "")

    env = Environment(loader=BaseLoader())
    env.globals["confidence_label"] = confidence_label
    template = env.from_string(template_str)
    return template.render(**data)


def validate_report_data(report_type: str, data: dict) -> List[str]:
    """验证报告类型所需字段是否存在。"""
    errors = []
    required_all = ["title", "tlp"]
    for field in required_all:
        if field not in data:
            errors.append(f"缺少必填字段：{field}")
    if data.get("tlp") and data["tlp"] not in TLP_LEVELS:
        errors.append(f"无效的 TLP 级别：{data['tlp']}。有效值：{list(TLP_LEVELS.keys())}")

    type_required = {
        "strategic": ["executive_summary", "threat_overview", "key_judgments", "recommendations"],
        "operational": ["executive_summary", "adversary", "ttps", "recommendations"],
        "tactical": ["summary", "iocs"],
        "flash": ["what_is_happening", "immediate_risk", "immediate_actions"],
    }
    for field in type_required.get(report_type, []):
        if field not in data:
            errors.append(f"{report_type} 报告缺少字段：{field}")
    return errors


def quality_check(rendered: str) -> List[str]:
    """对渲染的报告运行质量检查。"""
    issues = []
    if len(rendered) < 200:
        issues.append("报告过短，可能缺乏足够细节")
    if "TLP:" not in rendered:
        issues.append("缺少 TLP 分类标记")
    unqualified = 0
    for keyword in ["will", "is certain", "definitely", "undoubtedly"]:
        if keyword in rendered.lower():
            unqualified += 1
    if unqualified > 0:
        issues.append(f"发现 {unqualified} 处可能需要添加置信度限定词的声明")
    return issues


def generate_report(report_type: str, data_path: str, output_dir: str) -> dict:
    """加载数据、验证、渲染并保存报告。"""
    with open(data_path, "r") as f:
        data = json.load(f)

    validation_errors = validate_report_data(report_type, data)
    if validation_errors:
        logger.warning("验证问题：%s", validation_errors)

    rendered = render_report(report_type, data)
    quality_issues = quality_check(rendered)
    if quality_issues:
        logger.warning("质量问题：%s", quality_issues)

    report_filename = f"{report_type}_report_{datetime.utcnow().strftime('%Y%m%d')}.md"
    report_path = os.path.join(output_dir, report_filename)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(rendered)
    logger.info("报告已保存至 %s", report_path)

    return {
        "report_type": report_type,
        "output_path": report_path,
        "tlp": data.get("tlp", "AMBER"),
        "validation_errors": validation_errors,
        "quality_issues": quality_issues,
        "rendered_length": len(rendered),
    }


def main():
    parser = argparse.ArgumentParser(description="威胁情报报告生成器")
    parser.add_argument("--type", required=True, choices=list(REPORT_TEMPLATES.keys()),
                        help="报告类型：strategic、operational、tactical、flash")
    parser.add_argument("--data", required=True, help="包含报告内容的 JSON 数据文件路径")
    parser.add_argument("--output-dir", default=".", help="输出目录")
    parser.add_argument("--output", default="report_meta.json")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    result = generate_report(args.type, args.data, args.output_dir)
    out_path = os.path.join(args.output_dir, args.output)
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
    logger.info("元数据已保存至 %s", out_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
