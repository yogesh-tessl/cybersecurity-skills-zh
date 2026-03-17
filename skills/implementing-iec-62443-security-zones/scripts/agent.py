#!/usr/bin/env python3
"""设计和审计IEC 62443安全区域与管道的代理。"""

import json
import argparse
from datetime import datetime
from collections import Counter


PURDUE_LEVELS = {
    0: {"name": "过程层", "description": "传感器、执行器、现场设备"},
    1: {"name": "基本控制层", "description": "PLC、RTU、安全系统"},
    2: {"name": "区域监控层", "description": "HMI、工程师工作站"},
    3: {"name": "站点运营层", "description": "历史服务器、OPC服务器、MES"},
    3.5: {"name": "DMZ", "description": "IT/OT非军事化区"},
    4: {"name": "企业层", "description": "ERP、邮件、业务系统"},
    5: {"name": "外部", "description": "互联网、云、供应商"},
}

SECURITY_LEVELS = {
    "SL1": "防护偶然或无意违规",
    "SL2": "防护使用简单手段的有意违规",
    "SL3": "防护具有中等资源的复杂攻击",
    "SL4": "防护具有大量资源的国家级攻击",
}


def audit_zone_architecture(zones_path):
    """审计IEC 62443区域架构的合规性。"""
    with open(zones_path) as f:
        architecture = json.load(f)
    zones = architecture.get("zones", [])
    conduits = architecture.get("conduits", [])
    findings = []

    for zone in zones:
        zone_name = zone.get("name", "")
        sl_target = zone.get("sl_target", zone.get("security_level", ""))
        sl_achieved = zone.get("sl_achieved", zone.get("current_sl", ""))
        purdue_level = zone.get("purdue_level", -1)

        if not sl_target:
            findings.append({"zone": zone_name, "issue": "未定义SL-T",
                             "severity": "CRITICAL"})
        if sl_target and sl_achieved:
            t = int(sl_target.replace("SL", ""))
            a = int(sl_achieved.replace("SL", ""))
            if a < t:
                findings.append({
                    "zone": zone_name,
                    "issue": f"SL差距: 目标={sl_target} 已达到={sl_achieved}",
                    "severity": "HIGH",
                })

        if not zone.get("assets"):
            findings.append({"zone": zone_name, "issue": "未记录资产",
                             "severity": "MEDIUM"})

        if purdue_level in (0, 1) and sl_target in ("SL1", ""):
            findings.append({
                "zone": zone_name,
                "issue": f"Purdue Level {purdue_level}的SL过低",
                "severity": "HIGH",
                "recommendation": "关键控制区应目标SL3+",
            })

    for conduit in conduits:
        src = conduit.get("source_zone", "")
        dst = conduit.get("destination_zone", "")
        controls = conduit.get("security_controls", [])

        if not controls:
            findings.append({
                "conduit": f"{src} -> {dst}",
                "issue": "管道上无安全控制",
                "severity": "CRITICAL",
            })

        if not conduit.get("firewall", False):
            findings.append({
                "conduit": f"{src} -> {dst}",
                "issue": "管道上无防火墙",
                "severity": "HIGH",
            })

        if conduit.get("allows_remote_access", False) and \
                not conduit.get("requires_mfa", False):
            findings.append({
                "conduit": f"{src} -> {dst}",
                "issue": "远程访问管道无MFA",
                "severity": "CRITICAL",
            })

    # 检查从5级到0/1级的直接管道
    for conduit in conduits:
        src_level = conduit.get("source_purdue_level", -1)
        dst_level = conduit.get("destination_purdue_level", -1)
        if (src_level >= 4 and dst_level <= 1) or (dst_level >= 4 and src_level <= 1):
            if not conduit.get("passes_through_dmz", False):
                findings.append({
                    "conduit": f"{conduit.get('source_zone')} -> {conduit.get('destination_zone')}",
                    "issue": "绕过DMZ的直接IT到OT管道",
                    "severity": "CRITICAL",
                })

    return findings


def generate_zone_template(facility_name, zone_count=5):
    """基于Purdue模型生成IEC 62443区域模板。"""
    zones = [
        {"name": f"{facility_name}_Level0_Field",
         "purdue_level": 0, "sl_target": "SL2",
         "description": "现场仪表、传感器、执行器",
         "assets": ["PLC I/O模块", "传感器", "执行器"]},
        {"name": f"{facility_name}_Level1_Control",
         "purdue_level": 1, "sl_target": "SL3",
         "description": "PLC、RTU、安全控制器",
         "assets": ["PLC", "安全控制器", "RTU"]},
        {"name": f"{facility_name}_Level2_Supervisory",
         "purdue_level": 2, "sl_target": "SL3",
         "description": "HMI、工程师工作站",
         "assets": ["HMI工作站", "工程师工作站"]},
        {"name": f"{facility_name}_Level3_Operations",
         "purdue_level": 3, "sl_target": "SL2",
         "description": "历史服务器、OPC、MES",
         "assets": ["历史服务器", "OPC网关", "MES"]},
        {"name": f"{facility_name}_DMZ",
         "purdue_level": 3.5, "sl_target": "SL3",
         "description": "IT/OT非军事化区",
         "assets": ["数据二极管", "补丁服务器", "AV更新服务器"]},
    ]

    conduits = [
        {"source_zone": zones[0]["name"], "destination_zone": zones[1]["name"],
         "protocols": ["Modbus", "PROFINET"], "firewall": True,
         "security_controls": ["协议感知防火墙", "DPI"]},
        {"source_zone": zones[1]["name"], "destination_zone": zones[2]["name"],
         "protocols": ["EtherNet/IP", "OPC UA"], "firewall": True,
         "security_controls": ["工业防火墙", "白名单"]},
        {"source_zone": zones[2]["name"], "destination_zone": zones[3]["name"],
         "protocols": ["OPC UA", "SQL"], "firewall": True,
         "security_controls": ["防火墙", "网络监控"]},
        {"source_zone": zones[3]["name"], "destination_zone": zones[4]["name"],
         "protocols": ["HTTPS", "SFTP"], "firewall": True,
         "security_controls": ["数据二极管", "防火墙", "IDS"]},
    ]

    return {"zones": zones, "conduits": conduits}


def assess_sl_requirements(risk_assessment_path):
    """将风险评估结果映射到IEC 62443安全级别目标。"""
    with open(risk_assessment_path) as f:
        assessment = json.load(f)
    zones = assessment.get("zones", [])
    recommendations = []
    for zone in zones:
        threat_level = zone.get("threat_level", "medium").lower()
        impact = zone.get("impact", "medium").lower()
        if threat_level == "high" and impact in ("high", "critical"):
            sl = "SL4"
        elif threat_level == "high" or impact == "high":
            sl = "SL3"
        elif threat_level == "medium":
            sl = "SL2"
        else:
            sl = "SL1"
        recommendations.append({
            "zone": zone.get("name", ""),
            "threat_level": threat_level,
            "impact": impact,
            "recommended_sl": sl,
            "sl_description": SECURITY_LEVELS[sl],
        })
    return recommendations


def main():
    parser = argparse.ArgumentParser(description="IEC 62443安全区域代理")
    parser.add_argument("--zones", help="要审计的区域架构JSON")
    parser.add_argument("--risk-assessment", help="用于SL映射的风险评估JSON")
    parser.add_argument("--facility", help="用于模板生成的设施名称")
    parser.add_argument("--action", choices=["audit", "template", "sl-map", "full"],
                        default="full")
    parser.add_argument("--output", default="iec62443_zones_report.json")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat(), "results": {}}

    if args.action in ("audit", "full") and args.zones:
        findings = audit_zone_architecture(args.zones)
        report["results"]["audit"] = findings
        critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        print(f"[+] 区域审计: {len(findings)} 个发现, {critical} 个严重")

    if args.action in ("template", "full") and args.facility:
        template = generate_zone_template(args.facility)
        report["results"]["template"] = template
        print(f"[+] 模板: {len(template['zones'])} 个区域, {len(template['conduits'])} 个管道")

    if args.action in ("sl-map", "full") and args.risk_assessment:
        recommendations = assess_sl_requirements(args.risk_assessment)
        report["results"]["sl_recommendations"] = recommendations
        print(f"[+] {len(recommendations)} 个区域的SL建议")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
