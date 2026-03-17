#!/usr/bin/env python3
"""SIEM 检测用例管理 Agent，包含 ATT&CK 覆盖率映射。"""

import json
import sys
import argparse
from datetime import datetime
from collections import Counter

try:
    from attackcti import attack_client
except ImportError:
    print("请安装 attackcti：pip install attackcti")
    sys.exit(1)

try:
    import splunklib.client as splunk_client
    import splunklib.results as splunk_results
    HAS_SPLUNK = True
except ImportError:
    HAS_SPLUNK = False


USE_CASE_TEMPLATES = {
    "brute_force_login": {
        "name": "暴力破解认证尝试",
        "technique": "T1110",
        "tactic": "credential-access",
        "data_sources": ["Windows Security 4625", "Linux auth.log", "VPN 日志"],
        "splunk_query": ('index=wineventlog EventCode=4625 '
                         '| stats count by src_ip, TargetUserName '
                         '| where count > 10'),
        "threshold": 10,
        "severity": "high",
        "sla_response": "15 分钟",
    },
    "lateral_movement_psexec": {
        "name": "通过 PsExec 进行横向移动",
        "technique": "T1021.002",
        "tactic": "lateral-movement",
        "data_sources": ["Windows Security 7045", "Sysmon EventID 1"],
        "splunk_query": ('index=wineventlog EventCode=7045 '
                         'ServiceFileName="*PSEXESVC*" '
                         '| stats count by ComputerName, ServiceName'),
        "threshold": 1,
        "severity": "critical",
        "sla_response": "5 分钟",
    },
    "suspicious_powershell": {
        "name": "可疑 PowerShell 执行",
        "technique": "T1059.001",
        "tactic": "execution",
        "data_sources": ["Sysmon EventID 1", "PowerShell 4104"],
        "splunk_query": ('index=sysmon EventCode=1 Image="*powershell.exe" '
                         '(CommandLine="*-enc*" OR CommandLine="*invoke-expression*" '
                         'OR CommandLine="*downloadstring*")'),
        "threshold": 1,
        "severity": "high",
        "sla_response": "10 分钟",
    },
    "data_exfiltration_dns": {
        "name": "基于 DNS 的数据外泄",
        "technique": "T1048.003",
        "tactic": "exfiltration",
        "data_sources": ["DNS 查询日志", "Zeek dns.log"],
        "splunk_query": ('index=dns query_length>50 '
                         '| stats count dc(query) as unique_queries by src_ip '
                         '| where unique_queries > 100'),
        "threshold": 100,
        "severity": "high",
        "sla_response": "15 分钟",
    },
    "privilege_escalation_new_admin": {
        "name": "权限提升 - 新建管理员账户",
        "technique": "T1098",
        "tactic": "persistence",
        "data_sources": ["Windows Security 4728", "Windows Security 4732"],
        "splunk_query": ('index=wineventlog (EventCode=4728 OR EventCode=4732) '
                         'TargetGroup="Administrators" '
                         '| stats count by SubjectUserName, MemberName, TargetGroup'),
        "threshold": 1,
        "severity": "critical",
        "sla_response": "5 分钟",
    },
    "credential_dumping_lsass": {
        "name": "凭据转储 - LSASS 访问",
        "technique": "T1003.001",
        "tactic": "credential-access",
        "data_sources": ["Sysmon EventID 10"],
        "splunk_query": ('index=sysmon EventCode=10 TargetImage="*lsass.exe" '
                         'NOT SourceImage IN ("*\\csrss.exe","*\\services.exe") '
                         '| stats count by SourceImage, SourceUser'),
        "threshold": 1,
        "severity": "critical",
        "sla_response": "5 分钟",
    },
    "ransomware_file_encryption": {
        "name": "勒索软件文件加密活动",
        "technique": "T1486",
        "tactic": "impact",
        "data_sources": ["Sysmon EventID 11", "Windows Security 4663"],
        "splunk_query": ('index=sysmon EventCode=11 '
                         '| stats dc(TargetFilename) as file_count by Image '
                         '| where file_count > 100'),
        "threshold": 100,
        "severity": "critical",
        "sla_response": "立即",
    },
}


def get_attack_coverage(techniques_covered):
    """计算 ATT&CK 覆盖率百分比。"""
    client = attack_client()
    all_techniques = client.get_techniques()
    enterprise = [t for t in all_techniques
                  if any("enterprise-attack" in ref.get("url", "")
                         for ref in t.get("external_references", []))]
    total = len(enterprise)
    covered = len(set(techniques_covered))
    return {"total_techniques": total, "covered": covered,
            "coverage_pct": round(covered / max(total, 1) * 100, 1)}


def map_use_cases_to_attack():
    """将所有用例模板映射到 ATT&CK 技术和战术。"""
    tactic_coverage = Counter()
    technique_list = []
    for uc_id, uc in USE_CASE_TEMPLATES.items():
        tactic_coverage[uc["tactic"]] += 1
        technique_list.append(uc["technique"])
    return {"tactics": dict(tactic_coverage), "techniques": technique_list,
            "total_use_cases": len(USE_CASE_TEMPLATES)}


def validate_use_case_data_sources(use_case_id):
    """验证用例所需的数据源是否可用。"""
    uc = USE_CASE_TEMPLATES.get(use_case_id)
    if not uc:
        return {"error": f"用例 {use_case_id} 不存在"}
    return {
        "use_case": uc["name"],
        "required_data_sources": uc["data_sources"],
        "validation_note": "请验证这些日志源已正确解析后摄取到 SIEM",
    }


def generate_sigma_rule(use_case_id):
    """为用例生成 Sigma 检测规则。"""
    uc = USE_CASE_TEMPLATES.get(use_case_id)
    if not uc:
        return None
    return {
        "title": uc["name"],
        "id": f"sigma-{use_case_id}",
        "status": "experimental",
        "description": f"检测 {uc['name']}，映射至 ATT&CK {uc['technique']}",
        "references": [f"https://attack.mitre.org/techniques/{uc['technique'].replace('.', '/')}/"],
        "tags": [f"attack.{uc['tactic']}", f"attack.{uc['technique'].lower()}"],
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"condition": "selection"},
        "level": uc["severity"],
        "falsepositives": ["合法管理活动"],
    }


def run_detection_coverage_report():
    """生成 SIEM 检测覆盖率报告。"""
    print(f"\n{'='*60}")
    print(f"  SIEM 检测用例报告")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    mapping = map_use_cases_to_attack()
    print(f"--- 用例库（共 {mapping['total_use_cases']} 条规则）---")
    for uc_id, uc in USE_CASE_TEMPLATES.items():
        print(f"  [{uc['severity'].upper():>8}] {uc['name']}")
        print(f"           ATT&CK: {uc['technique']} ({uc['tactic']}) | SLA: {uc['sla_response']}")

    print(f"\n--- 战术覆盖率 ---")
    for tactic, count in sorted(mapping["tactics"].items(), key=lambda x: -x[1]):
        bar = "#" * count
        print(f"  {tactic:<25} {bar} ({count})")

    print(f"\n--- ATT&CK 覆盖率 ---")
    try:
        coverage = get_attack_coverage(mapping["techniques"])
        print(f"  Enterprise 技术总数：{coverage['total_techniques']}")
        print(f"  用例已覆盖：         {coverage['covered']}")
        print(f"  覆盖率百分比：       {coverage['coverage_pct']}%")
    except Exception as e:
        print(f"  无法计算覆盖率：{e}")

    print(f"\n--- 数据源需求 ---")
    all_sources = set()
    for uc in USE_CASE_TEMPLATES.values():
        all_sources.update(uc["data_sources"])
    for src in sorted(all_sources):
        print(f"  - {src}")

    print(f"\n{'='*60}\n")
    return {"use_cases": mapping, "data_sources": list(all_sources)}


def main():
    parser = argparse.ArgumentParser(description="SIEM 检测用例 Agent")
    parser.add_argument("--report", action="store_true", help="生成检测覆盖率报告")
    parser.add_argument("--sigma", help="为用例 ID 生成 Sigma 规则")
    parser.add_argument("--validate", help="验证用例 ID 的数据源")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.report:
        report = run_detection_coverage_report()
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    elif args.sigma:
        rule = generate_sigma_rule(args.sigma)
        print(json.dumps(rule, indent=2) if rule else f"用例 '{args.sigma}' 不存在")
    elif args.validate:
        result = validate_use_case_data_sources(args.validate)
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
