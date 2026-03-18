#!/usr/bin/env python3
"""SSVC 漏洞分级处理器（SSVC Vulnerability Triage Processor）。

根据 CISA 的利益相关者特定漏洞分类（SSVC，Stakeholder-Specific Vulnerability
Categorization）决策树评估漏洞，并生成优先级分级报告。
"""

import argparse
import csv
import json
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SSVC_SLA = {
    "Act": 2,
    "Attend": 14,
    "Track*": 60,
    "Track": 90,
}


def fetch_kev_catalog():
    """下载 CISA 已知被利用漏洞（KEV）目录。"""
    resp = requests.get(KEV_URL, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def fetch_epss_scores(cve_ids):
    """从 FIRST API 获取一批 CVE ID 的 EPSS 评分。"""
    scores = {}
    batch_size = 100
    for i in range(0, len(cve_ids), batch_size):
        batch = cve_ids[i : i + batch_size]
        params = {"cve": ",".join(batch)}
        resp = requests.get(EPSS_API, params=params, timeout=30)
        if resp.status_code == 200:
            for entry in resp.json().get("data", []):
                scores[entry["cve"]] = {
                    "epss": float(entry.get("epss", 0)),
                    "percentile": float(entry.get("percentile", 0)),
                }
        time.sleep(1)
    return scores


def fetch_nvd_cve(cve_id, api_key=None):
    """从 NVD API v2 获取 CVE 详情。"""
    params = {"cveId": cve_id}
    headers = {}
    if api_key:
        headers["apiKey"] = api_key
    resp = requests.get(NVD_API, params=params, headers=headers, timeout=30)
    if resp.status_code == 200:
        vulns = resp.json().get("vulnerabilities", [])
        if vulns:
            return vulns[0].get("cve", {})
    return None


def evaluate_exploitation(cve_id, kev_set, epss_scores):
    """判断利用状态：active（活跃）、poc（概念验证）或 none（无）。"""
    if cve_id in kev_set:
        return "active"
    epss_data = epss_scores.get(cve_id, {})
    if epss_data.get("epss", 0) > 0.5:
        return "poc"
    if epss_data.get("epss", 0) > 0.1:
        return "poc"
    return "none"


def evaluate_technical_impact(cvss_vector):
    """从 CVSS 向量字符串评估技术影响。"""
    if not cvss_vector:
        return "partial"
    vector_upper = cvss_vector.upper()
    if "S:C" in vector_upper:
        return "total"
    if "C:H" in vector_upper and "I:H" in vector_upper and "A:H" in vector_upper:
        return "total"
    if "C:H" in vector_upper and "I:H" in vector_upper:
        return "total"
    return "partial"


def evaluate_automatability(cvss_vector):
    """判断利用是否可自动化。"""
    if not cvss_vector:
        return "no"
    vector_upper = cvss_vector.upper()
    network = "AV:N" in vector_upper
    low_complexity = "AC:L" in vector_upper
    no_user_interaction = "UI:N" in vector_upper
    if network and low_complexity and no_user_interaction:
        return "yes"
    return "no"


def ssvc_decision(exploitation, tech_impact, automatability, mission_prevalence, public_wellbeing):
    """应用 CISA SSVC 决策树生成分级结果。

    返回以下之一：Act（立即行动）、Attend（关注）、Track*（重点跟踪）、Track（跟踪）
    """
    if exploitation == "active":
        if automatability == "yes":
            return "Act"
        if tech_impact == "total":
            if mission_prevalence in ("essential", "support"):
                return "Act"
            return "Attend"
        if mission_prevalence == "essential":
            return "Attend"
        if public_wellbeing in ("irreversible", "material"):
            return "Attend"
        return "Attend"

    if exploitation == "poc":
        if automatability == "yes" and tech_impact == "total":
            if mission_prevalence in ("essential", "support"):
                return "Attend"
            return "Track*"
        if tech_impact == "total" and mission_prevalence == "essential":
            return "Attend"
        if public_wellbeing == "irreversible":
            return "Attend"
        return "Track*"

    # exploitation == "none"
    if tech_impact == "total" and mission_prevalence == "essential":
        return "Track*"
    if automatability == "yes" and mission_prevalence == "essential":
        return "Track*"
    return "Track"


def parse_nessus_csv(filepath):
    """将 Nessus CSV 导出解析为漏洞记录。"""
    vulns = []
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve = row.get("CVE", "").strip()
            if not cve or not cve.startswith("CVE-"):
                continue
            vulns.append(
                {
                    "cve_id": cve,
                    "host": row.get("Host", "unknown"),
                    "port": row.get("Port", ""),
                    "plugin_name": row.get("Name", ""),
                    "severity": row.get("Severity", ""),
                    "cvss_vector": row.get("CVSS V3 Vector", ""),
                    "description": row.get("Synopsis", ""),
                }
            )
    return vulns


def parse_openvas_xml(filepath):
    """将 OpenVAS XML 报告解析为漏洞记录。"""
    vulns = []
    tree = ET.parse(filepath)
    root = tree.getroot()
    for result in root.iter("result"):
        nvt = result.find("nvt")
        if nvt is None:
            continue
        cve_elem = nvt.find("cve")
        if cve_elem is None or not cve_elem.text or cve_elem.text == "NOCVE":
            continue
        host_elem = result.find("host")
        port_elem = result.find("port")
        vulns.append(
            {
                "cve_id": cve_elem.text.strip(),
                "host": host_elem.text.strip() if host_elem is not None else "unknown",
                "port": port_elem.text.strip() if port_elem is not None else "",
                "plugin_name": nvt.findtext("name", ""),
                "severity": result.findtext("severity", ""),
                "cvss_vector": nvt.findtext("tags", ""),
                "description": result.findtext("description", ""),
            }
        )
    return vulns


def parse_generic_csv(filepath):
    """解析包含 cve_id、host、cvss_vector 列的通用 CSV 文件。"""
    vulns = []
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve = row.get("cve_id", "").strip()
            if not cve:
                continue
            vulns.append(
                {
                    "cve_id": cve,
                    "host": row.get("host", "unknown"),
                    "port": row.get("port", ""),
                    "plugin_name": row.get("plugin_name", ""),
                    "severity": row.get("severity", ""),
                    "cvss_vector": row.get("cvss_vector", ""),
                    "description": row.get("description", ""),
                    "mission_prevalence": row.get("mission_prevalence", "support"),
                    "public_wellbeing": row.get("public_wellbeing", "minimal"),
                }
            )
    return vulns


def run_triage(vulns, kev_set, epss_scores, default_mission="support", default_wellbeing="minimal"):
    """对漏洞记录列表执行 SSVC 分级。"""
    results = []
    for vuln in vulns:
        cve_id = vuln["cve_id"]
        exploitation = evaluate_exploitation(cve_id, kev_set, epss_scores)
        tech_impact = evaluate_technical_impact(vuln.get("cvss_vector", ""))
        automatability = evaluate_automatability(vuln.get("cvss_vector", ""))
        mission = vuln.get("mission_prevalence", default_mission)
        wellbeing = vuln.get("public_wellbeing", default_wellbeing)

        outcome = ssvc_decision(exploitation, tech_impact, automatability, mission, wellbeing)
        epss_data = epss_scores.get(cve_id, {})

        results.append(
            {
                "cve_id": cve_id,
                "host": vuln.get("host", "unknown"),
                "port": vuln.get("port", ""),
                "plugin_name": vuln.get("plugin_name", ""),
                "ssvc_outcome": outcome,
                "sla_days": SSVC_SLA[outcome],
                "exploitation_status": exploitation,
                "technical_impact": tech_impact,
                "automatability": automatability,
                "mission_prevalence": mission,
                "public_wellbeing": wellbeing,
                "epss_score": epss_data.get("epss", 0),
                "epss_percentile": epss_data.get("percentile", 0),
                "in_kev": cve_id in kev_set,
            }
        )

    outcome_order = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
    results.sort(key=lambda r: (outcome_order.get(r["ssvc_outcome"], 4), -r["epss_score"]))
    return results


def generate_report(results, output_path, report_format="json"):
    """以 JSON 或 CSV 格式生成分级报告。"""
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_vulnerabilities": len(results),
        "outcome_counts": {},
        "results": results,
    }
    for r in results:
        outcome = r["ssvc_outcome"]
        summary["outcome_counts"][outcome] = summary["outcome_counts"].get(outcome, 0) + 1

    if report_format == "csv":
        if results:
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=results[0].keys())
                writer.writeheader()
                writer.writerows(results)
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    return summary


def main():
    parser = argparse.ArgumentParser(description="SSVC 漏洞分级处理器")
    parser.add_argument("--input", required=True, help="漏洞扫描结果文件路径")
    parser.add_argument("--output", default="ssvc_triage_report.json", help="输出报告路径")
    parser.add_argument(
        "--format",
        choices=["nessus", "openvas", "generic"],
        default="generic",
        help="输入格式",
    )
    parser.add_argument(
        "--output-format", choices=["json", "csv"], default="json", help="输出格式"
    )
    parser.add_argument("--nvd-api-key", help="NVD API 密钥（用于提高速率限制）")
    parser.add_argument(
        "--mission-prevalence",
        choices=["minimal", "support", "essential"],
        default="support",
        help="默认任务普及度",
    )
    parser.add_argument(
        "--public-wellbeing",
        choices=["minimal", "material", "irreversible"],
        default="minimal",
        help="默认公众福祉影响",
    )
    args = parser.parse_args()

    print("[*] 正在获取 CISA KEV 目录...")
    kev_set = fetch_kev_catalog()
    print(f"    已加载 {len(kev_set)} 个已知被利用漏洞")

    print(f"[*] 正在解析输入文件: {args.input}")
    if args.format == "nessus":
        vulns = parse_nessus_csv(args.input)
    elif args.format == "openvas":
        vulns = parse_openvas_xml(args.input)
    else:
        vulns = parse_generic_csv(args.input)
    print(f"    发现 {len(vulns)} 条漏洞记录")

    cve_ids = list({v["cve_id"] for v in vulns})
    print(f"[*] 正在获取 {len(cve_ids)} 个唯一 CVE 的 EPSS 评分...")
    epss_scores = fetch_epss_scores(cve_ids)

    print("[*] 正在执行 SSVC 分级...")
    results = run_triage(
        vulns, kev_set, epss_scores, args.mission_prevalence, args.public_wellbeing
    )

    print(f"[*] 正在生成报告: {args.output}")
    summary = generate_report(results, args.output, args.output_format)

    print("\n[+] SSVC 分级摘要:")
    for outcome, count in sorted(summary["outcome_counts"].items()):
        print(f"    {outcome}: {count}")
    print(f"    总计: {summary['total_vulnerabilities']}")


if __name__ == "__main__":
    main()
