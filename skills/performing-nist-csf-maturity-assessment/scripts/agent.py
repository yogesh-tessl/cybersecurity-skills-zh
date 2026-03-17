#!/usr/bin/env python3
"""执行 NIST 网络安全框架（CSF）成熟度评估的 Agent。"""

import json
import argparse
import csv
from datetime import datetime
from pathlib import Path


NIST_CSF_FUNCTIONS = {
    "IDENTIFY": {
        "categories": ["ID.AM", "ID.BE", "ID.GV", "ID.RA", "ID.RM", "ID.SC"],
        "descriptions": {
            "ID.AM": "资产管理（Asset Management）",
            "ID.BE": "业务环境（Business Environment）",
            "ID.GV": "治理（Governance）",
            "ID.RA": "风险评估（Risk Assessment）",
            "ID.RM": "风险管理战略（Risk Management Strategy）",
            "ID.SC": "供应链风险管理（Supply Chain Risk Management）",
        },
    },
    "PROTECT": {
        "categories": ["PR.AC", "PR.AT", "PR.DS", "PR.IP", "PR.MA", "PR.PT"],
        "descriptions": {
            "PR.AC": "身份管理与访问控制（Identity Management & Access Control）",
            "PR.AT": "安全意识与培训（Awareness and Training）",
            "PR.DS": "数据安全（Data Security）",
            "PR.IP": "信息保护流程（Information Protection Processes）",
            "PR.MA": "维护（Maintenance）",
            "PR.PT": "防护技术（Protective Technology）",
        },
    },
    "DETECT": {
        "categories": ["DE.AE", "DE.CM", "DE.DP"],
        "descriptions": {
            "DE.AE": "异常与事件（Anomalies and Events）",
            "DE.CM": "安全持续监控（Security Continuous Monitoring）",
            "DE.DP": "检测流程（Detection Processes）",
        },
    },
    "RESPOND": {
        "categories": ["RS.RP", "RS.CO", "RS.AN", "RS.MI", "RS.IM"],
        "descriptions": {
            "RS.RP": "响应规划（Response Planning）",
            "RS.CO": "通信（Communications）",
            "RS.AN": "分析（Analysis）",
            "RS.MI": "缓解（Mitigation）",
            "RS.IM": "改进（Improvements）",
        },
    },
    "RECOVER": {
        "categories": ["RC.RP", "RC.IM", "RC.CO"],
        "descriptions": {
            "RC.RP": "恢复规划（Recovery Planning）",
            "RC.IM": "改进（Improvements）",
            "RC.CO": "通信（Communications）",
        },
    },
}

MATURITY_LEVELS = {
    1: "部分（Partial）— 风险管理实践未正式化",
    2: "风险知情（Risk Informed）— 风险管理已批准但非全组织范围",
    3: "可重复（Repeatable）— 政策和实践已正式批准并以政策形式表达",
    4: "自适应（Adaptive）— 组织基于经验教训和预测指标持续适应",
}


def assess_from_csv(assessment_file):
    """从 CSV 加载评估响应并计算成熟度得分。"""
    with open(assessment_file, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    scores = {}
    for row in rows:
        category = row.get("category", row.get("Category", row.get("subcategory", "")))
        score = int(row.get("score", row.get("maturity_level", row.get("Score", 0))))
        target = int(row.get("target", row.get("Target", 3)))
        function_name = ""
        for fn, data in NIST_CSF_FUNCTIONS.items():
            if any(category.startswith(c) for c in data["categories"]):
                function_name = fn
                break
        scores.setdefault(function_name or "UNKNOWN", []).append({
            "category": category, "score": score, "target": target, "gap": target - score,
        })
    function_scores = {}
    for fn, items in scores.items():
        avg = sum(i["score"] for i in items) / len(items) if items else 0
        avg_target = sum(i["target"] for i in items) / len(items) if items else 0
        function_scores[fn] = {
            "average_maturity": round(avg, 1),
            "target_maturity": round(avg_target, 1),
            "gap": round(avg_target - avg, 1),
            "categories_assessed": len(items),
            "below_target": sum(1 for i in items if i["gap"] > 0),
        }
    overall = sum(fs["average_maturity"] for fs in function_scores.values()) / max(len(function_scores), 1)
    return {
        "assessment_file": assessment_file,
        "overall_maturity": round(overall, 1),
        "overall_level": MATURITY_LEVELS.get(round(overall), "Unknown"),
        "function_scores": function_scores,
        "total_categories": sum(fs["categories_assessed"] for fs in function_scores.values()),
        "categories_below_target": sum(fs["below_target"] for fs in function_scores.values()),
    }


def generate_gap_analysis(assessment_file):
    """生成带优先级建议的详细差距分析。"""
    assessment = assess_from_csv(assessment_file)
    gaps = []
    for fn, data in assessment["function_scores"].items():
        if data["gap"] > 0:
            gaps.append({
                "function": fn, "current": data["average_maturity"],
                "target": data["target_maturity"], "gap": data["gap"],
                "priority": "HIGH" if data["gap"] >= 2 else "MEDIUM" if data["gap"] >= 1 else "LOW",
            })
    gaps.sort(key=lambda x: x["gap"], reverse=True)
    return {
        "generated": datetime.utcnow().isoformat(),
        "overall_maturity": assessment["overall_maturity"],
        "gaps": gaps,
        "high_priority_gaps": [g for g in gaps if g["priority"] == "HIGH"],
    }


def create_assessment_template(output_file=None):
    """创建空白的 NIST CSF 评估 CSV 模板。"""
    rows = [["category", "description", "score", "target", "evidence", "notes"]]
    for fn, data in NIST_CSF_FUNCTIONS.items():
        for cat in data["categories"]:
            rows.append([cat, data["descriptions"].get(cat, ""), "", "3", "", ""])
    if output_file:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerows(rows)
    return {"template_rows": len(rows) - 1, "functions": list(NIST_CSF_FUNCTIONS.keys()),
            "output": output_file, "categories": [r[0] for r in rows[1:]]}


def generate_executive_summary(assessment_file):
    """生成管理层成熟度摘要。"""
    assessment = assess_from_csv(assessment_file)
    gap = generate_gap_analysis(assessment_file)
    return {
        "generated": datetime.utcnow().isoformat(),
        "framework": "NIST CSF 2.0",
        "overall_maturity_score": assessment["overall_maturity"],
        "maturity_level": assessment["overall_level"],
        "total_categories_assessed": assessment["total_categories"],
        "categories_meeting_target": assessment["total_categories"] - assessment["categories_below_target"],
        "categories_below_target": assessment["categories_below_target"],
        "function_summary": {fn: {"score": d["average_maturity"], "target": d["target_maturity"]}
                            for fn, d in assessment["function_scores"].items()},
        "top_gaps": gap["high_priority_gaps"][:5],
    }


def main():
    parser = argparse.ArgumentParser(description="NIST CSF 成熟度评估 Agent")
    sub = parser.add_subparsers(dest="command")
    a = sub.add_parser("assess", help="从 CSV 运行成熟度评估")
    a.add_argument("--csv", required=True)
    g = sub.add_parser("gaps", help="生成差距分析")
    g.add_argument("--csv", required=True)
    t = sub.add_parser("template", help="创建评估模板")
    t.add_argument("--output", help="输出 CSV 文件路径")
    e = sub.add_parser("executive", help="管理层摘要")
    e.add_argument("--csv", required=True)
    args = parser.parse_args()
    if args.command == "assess":
        result = assess_from_csv(args.csv)
    elif args.command == "gaps":
        result = generate_gap_analysis(args.csv)
    elif args.command == "template":
        result = create_assessment_template(args.output)
    elif args.command == "executive":
        result = generate_executive_summary(args.csv)
    else:
        parser.print_help()
        return
    print(json.dumps(result, indent=2, default=str, ensure_ascii=False))


if __name__ == "__main__":
    main()
