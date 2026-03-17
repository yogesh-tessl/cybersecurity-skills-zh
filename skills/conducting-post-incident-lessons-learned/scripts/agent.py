#!/usr/bin/env python3
"""事件后经验总结分析 Agent。"""

import json
import sys
import argparse
from datetime import datetime


def analyze_incident_timeline(incident_data):
    """分析事件时间线以找出响应差距。"""
    gaps = []
    if not incident_data:
        return gaps
    events = incident_data.get("timeline", [])
    for i in range(1, len(events)):
        prev_time = datetime.fromisoformat(events[i-1]["timestamp"])
        curr_time = datetime.fromisoformat(events[i]["timestamp"])
        delta_minutes = (curr_time - prev_time).total_seconds() / 60
        if delta_minutes > 30:
            gaps.append({
                "between": f"{events[i-1]['action']} -> {events[i]['action']}",
                "gap_minutes": round(delta_minutes),
                "severity": "HIGH" if delta_minutes > 120 else "MEDIUM",
                "recommendation": "通过自动化运行手册减少响应时间",
            })
    return gaps


def calculate_metrics(incident_data):
    """计算关键事件响应指标。"""
    timeline = incident_data.get("timeline", [])
    if len(timeline) < 2:
        return {}
    detect_time = None
    contain_time = None
    resolve_time = None
    for event in timeline:
        action = event.get("action", "").lower()
        ts = datetime.fromisoformat(event["timestamp"])
        if "detect" in action and not detect_time:
            detect_time = ts
        if "contain" in action and not contain_time:
            contain_time = ts
        if "resolve" in action or "close" in action:
            resolve_time = ts
    start = datetime.fromisoformat(timeline[0]["timestamp"])
    metrics = {}
    if detect_time:
        metrics["mttd_minutes"] = round((detect_time - start).total_seconds() / 60)
    if contain_time and detect_time:
        metrics["mttc_minutes"] = round((contain_time - detect_time).total_seconds() / 60)
    if resolve_time and detect_time:
        metrics["mttr_minutes"] = round((resolve_time - detect_time).total_seconds() / 60)
    return metrics


def generate_action_items(gaps, metrics):
    """从分析结果生成优先级行动项目。"""
    items = []
    if metrics.get("mttd_minutes", 0) > 60:
        items.append({
            "priority": "P1",
            "area": "检测",
            "action": "部署自动化检测规则以将 MTTD 降至 30 分钟以内",
            "owner": "SOC 工程团队",
        })
    if metrics.get("mttc_minutes", 0) > 120:
        items.append({
            "priority": "P1",
            "area": "遏制",
            "action": "在 SOAR 平台实施自动化遏制运行手册",
            "owner": "IR 团队",
        })
    for gap in gaps:
        if gap["severity"] == "HIGH":
            items.append({
                "priority": "P2",
                "area": "流程",
                "action": f"解决 {gap['between']} 之间的 {gap['gap_minutes']} 分钟差距",
                "owner": "IR 经理",
            })
    items.append({
        "priority": "P3",
        "area": "培训",
        "action": "在 30 天内基于事件场景安排桌面推演",
        "owner": "安全培训团队",
    })
    return items


def generate_report_template():
    """生成经验总结报告模板。"""
    return {
        "sections": [
            {"title": "执行摘要", "content": "事件和影响的简要概述"},
            {"title": "事件时间线", "content": "按时间顺序的事件序列"},
            {"title": "根本原因分析", "content": "根本原因识别"},
            {"title": "哪些措施有效", "content": "有效的响应措施"},
            {"title": "哪些需要改进", "content": "识别出的差距和失败"},
            {"title": "行动项目", "content": "有负责人和截止日期的优先级修复任务"},
            {"title": "指标", "content": "MTTD、MTTC、MTTR 度量值"},
            {"title": "附录", "content": "支撑证据、IOC、检测规则"},
        ],
    }


def run_analysis(incident_file):
    """执行事件后经验总结分析。"""
    print(f"\n{'='*60}")
    print(f"  事件后经验总结")
    print(f"  生成时间: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    incident_data = {}
    if incident_file:
        with open(incident_file, "r") as f:
            incident_data = json.load(f)

    metrics = calculate_metrics(incident_data)
    print(f"--- 响应指标 ---")
    for k, v in metrics.items():
        print(f"  {k}: {v} 分钟")

    gaps = analyze_incident_timeline(incident_data)
    print(f"\n--- 时间线差距（{len(gaps)} 个）---")
    for g in gaps:
        print(f"  [{g['severity']}] {g['between']}: {g['gap_minutes']} 分钟差距")

    items = generate_action_items(gaps, metrics)
    print(f"\n--- 行动项目（{len(items)} 项）---")
    for item in items:
        print(f"  [{item['priority']}] {item['area']}: {item['action']}")

    template = generate_report_template()
    print(f"\n--- 报告章节 ---")
    for s in template["sections"]:
        print(f"  - {s['title']}")

    return {"metrics": metrics, "gaps": gaps, "action_items": items, "template": template}


def main():
    parser = argparse.ArgumentParser(description="事件后经验总结 Agent")
    parser.add_argument("--incident-file", help="事件数据 JSON 文件")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_analysis(args.incident_file)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存到 {args.output}")


if __name__ == "__main__":
    main()
