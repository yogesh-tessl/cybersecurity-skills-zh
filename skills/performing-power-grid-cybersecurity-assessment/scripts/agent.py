#!/usr/bin/env python3
"""基于NERC CIP标准执行电力电网网络安全评估的代理。"""

import json
import argparse
import csv
from datetime import datetime
from pathlib import Path


NERC_CIP_STANDARDS = {
    "CIP-002": {"title": "BES网络系统分类", "checks": [
        "已识别并分类所有BES网络系统",
        "已为所有资产分配影响等级（高/中/低）",
        "已完成BES网络系统清单年度审查",
    ]},
    "CIP-003": {"title": "安全管理控制", "checks": [
        "已记录并审批网络安全政策",
        "已指定CIP合规高级管理人员",
        "已完成年度政策审查",
    ]},
    "CIP-004": {"title": "人员与培训", "checks": [
        "所有人员已完成安全意识培训",
        "已对具有授权访问权限的人员进行背景调查",
        "终止雇用后24小时内撤销访问权限",
    ]},
    "CIP-005": {"title": "电子安全边界", "checks": [
        "已定义电子安全边界（ESP）",
        "所有外部可路由连接通过EAP",
        "已记录入站/出站访问权限",
        "交互式远程访问使用加密和MFA",
    ]},
    "CIP-006": {"title": "物理安全", "checks": [
        "已定义物理安全边界（PSP）",
        "物理访问控制系统正常运行",
        "已制定访客陪同和记录程序",
    ]},
    "CIP-007": {"title": "系统安全管理", "checks": [
        "端口和服务文档保持最新",
        "35天内评估安全补丁",
        "已部署恶意代码防护",
        "已启用安全事件监控",
    ]},
    "CIP-008": {"title": "事件报告", "checks": [
        "已记录网络安全事件响应计划",
        "每年测试事件响应计划",
        "1小时内向E-ISAC报告可报告事件",
    ]},
    "CIP-009": {"title": "恢复计划", "checks": [
        "已记录BES网络系统恢复计划",
        "每年测试恢复计划",
        "备份介质安全存储",
    ]},
    "CIP-010": {"title": "配置变更管理", "checks": [
        "已记录基线配置",
        "网络系统的变更管理流程",
        "至少每15个月进行一次漏洞评估",
    ]},
    "CIP-011": {"title": "信息保护", "checks": [
        "已识别BES网络系统信息（BCSI）",
        "BCSI存储位置受保护",
        "已记录BCSI处置程序",
    ]},
    "CIP-013": {"title": "供应链风险管理", "checks": [
        "已记录供应链风险管理计划",
        "已进行供应商风险评估",
        "软件完整性验证程序",
    ]},
}


def generate_assessment_template(output_file=None):
    """生成NERC CIP合规性评估模板。"""
    rows = []
    for std_id, std in NERC_CIP_STANDARDS.items():
        for i, check in enumerate(std["checks"], 1):
            rows.append({
                "standard": std_id, "title": std["title"],
                "check_id": f"{std_id}-{i:02d}", "requirement": check,
                "status": "", "evidence": "", "gap": "", "remediation": "",
            })
    if output_file:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    return {"total_checks": len(rows), "standards": list(NERC_CIP_STANDARDS.keys()), "output": output_file}


def assess_compliance(assessment_csv):
    """对已完成评估的NERC CIP合规性进行评分。"""
    with open(assessment_csv, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    by_standard = {}
    total_pass = 0
    total_fail = 0
    for row in rows:
        std = row.get("standard", "")
        status = row.get("status", "").lower()
        is_pass = status in ("pass", "compliant", "yes", "met")
        is_fail = status in ("fail", "non-compliant", "no", "not met", "gap")
        by_standard.setdefault(std, {"pass": 0, "fail": 0, "total": 0})
        by_standard[std]["total"] += 1
        if is_pass:
            by_standard[std]["pass"] += 1
            total_pass += 1
        elif is_fail:
            by_standard[std]["fail"] += 1
            total_fail += 1
    for std in by_standard:
        d = by_standard[std]
        d["compliance_pct"] = round(d["pass"] / max(d["total"], 1) * 100, 1)
    gaps = [row for row in rows if row.get("status", "").lower() in ("fail", "non-compliant", "no", "not met", "gap")]
    return {
        "total_requirements": len(rows), "passed": total_pass, "failed": total_fail,
        "overall_compliance": round(total_pass / max(len(rows), 1) * 100, 1),
        "by_standard": by_standard,
        "gaps": [{"standard": g.get("standard"), "check": g.get("check_id"),
                  "requirement": g.get("requirement", "")[:150],
                  "gap": g.get("gap", "")[:150]} for g in gaps[:20]],
    }


def assess_esp_security(firewall_csv):
    """评估电子安全边界配置。"""
    with open(firewall_csv, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        rules = list(reader)
    findings = []
    for rule in rules:
        action = rule.get("action", "").lower()
        src = rule.get("source", rule.get("src", ""))
        dst = rule.get("destination", rule.get("dst", ""))
        if action == "allow" and src.lower() in ("any", "0.0.0.0/0"):
            findings.append({"rule": rule.get("id", rule.get("name", "")), "issue": "ALLOW_FROM_ANY", "severity": "CRITICAL"})
        if action == "allow" and rule.get("protocol", "").lower() in ("any", "all"):
            findings.append({"rule": rule.get("id", ""), "issue": "ALLOW_ANY_PROTOCOL", "severity": "HIGH"})
    has_default_deny = any(r.get("action", "").lower() in ("deny", "drop") and r.get("source", "").lower() in ("any", "0.0.0.0/0")
                          for r in rules)
    if not has_default_deny:
        findings.append({"issue": "NO_DEFAULT_DENY", "severity": "CRITICAL"})
    return {
        "total_rules": len(rules),
        "findings": findings[:20],
        "default_deny": has_default_deny,
        "esp_compliance": "PASS" if not findings else "FAIL",
    }


def main():
    parser = argparse.ArgumentParser(description="电力电网网络安全评估代理（NERC CIP）")
    sub = parser.add_subparsers(dest="command")
    t = sub.add_parser("template", help="生成NERC CIP评估模板")
    t.add_argument("--output", help="输出CSV文件")
    a = sub.add_parser("assess", help="评分合规性评估")
    a.add_argument("--csv", required=True)
    e = sub.add_parser("esp", help="评估电子安全边界")
    e.add_argument("--firewall-csv", required=True)
    args = parser.parse_args()
    if args.command == "template":
        result = generate_assessment_template(args.output)
    elif args.command == "assess":
        result = assess_compliance(args.csv)
    elif args.command == "esp":
        result = assess_esp_security(args.firewall_csv)
    else:
        parser.print_help()
        return
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
