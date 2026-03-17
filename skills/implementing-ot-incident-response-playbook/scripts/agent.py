#!/usr/bin/env python3
"""OT事件响应剧本代理 - 执行ICS/SCADA事件响应程序。"""

import json
import argparse
import logging
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

OT_INCIDENT_TYPES = {
    "unauthorized_plc_access": {"severity": "critical", "safety_impact": True},
    "hmi_compromise": {"severity": "critical", "safety_impact": True},
    "historian_breach": {"severity": "high", "safety_impact": False},
    "engineering_workstation_malware": {"severity": "critical", "safety_impact": True},
    "network_anomaly": {"severity": "medium", "safety_impact": False},
    "firmware_tampering": {"severity": "critical", "safety_impact": True},
    "ransomware_ot": {"severity": "critical", "safety_impact": True},
    "dos_scada": {"severity": "high", "safety_impact": True},
}


def assess_incident(incident_type, affected_assets):
    incident_info = OT_INCIDENT_TYPES.get(incident_type, {"severity": "medium", "safety_impact": False})
    has_safety_system = any(a.get("type") in ("SIS", "safety_plc", "emergency_shutdown") for a in affected_assets)
    return {
        "incident_type": incident_type,
        "base_severity": incident_info["severity"],
        "safety_impact": incident_info["safety_impact"] or has_safety_system,
        "affected_assets": len(affected_assets),
        "escalated_severity": "critical" if has_safety_system else incident_info["severity"],
        "requires_plant_shutdown": has_safety_system and incident_info["safety_impact"],
    }


def generate_containment_steps(incident_type, assessment):
    steps = [
        {"step": 1, "action": "通知OT运营和工厂安全经理", "priority": "immediate"},
        {"step": 2, "action": "验证安全仪表系统（SIS）是否正常运行", "priority": "immediate"},
        {"step": 3, "action": "记录当前过程状态和控制值", "priority": "immediate"},
    ]
    if incident_type in ("unauthorized_plc_access", "firmware_tampering"):
        steps.extend([
            {"step": 4, "action": "将受影响的PLC从网络隔离（不要断电）", "priority": "high"},
            {"step": 5, "action": "将受影响的过程切换到手动控制", "priority": "high"},
            {"step": 6, "action": "根据已知良好备份验证PLC程序完整性", "priority": "high"},
        ])
    elif incident_type == "ransomware_ot":
        steps.extend([
            {"step": 4, "action": "立即隔离IT/OT边界", "priority": "immediate"},
            {"step": 5, "action": "验证0-1级设备未受影响", "priority": "immediate"},
            {"step": 6, "action": "从受影响的HMI保留取证证据", "priority": "high"},
        ])
    elif incident_type == "hmi_compromise":
        steps.extend([
            {"step": 4, "action": "将被攻陷的HMI从控制网络断开", "priority": "immediate"},
            {"step": 5, "action": "激活备用HMI或手动操作", "priority": "high"},
        ])
    else:
        steps.extend([
            {"step": 4, "action": "隔离受影响的网络段", "priority": "high"},
            {"step": 5, "action": "在OT网络上启用增强监控", "priority": "medium"},
        ])
    return steps


def generate_recovery_plan(incident_type, affected_assets):
    return {
        "pre_recovery_checks": [
            "验证所有安全系统功能正常",
            "确认过程处于安全状态",
            "恢复前验证备份完整性",
        ],
        "recovery_steps": [
            "从已知良好的配置备份恢复",
            "根据工程文档重新验证PLC程序",
            "在操作员验证下进行分阶段重启",
            "监控过程值与基线对比24小时",
        ],
        "post_recovery_validation": [
            "将过程参数与事件前基线进行比较",
            "运行安全系统功能测试",
            "验证所有控制回路正常运行",
        ],
    }


def generate_report(assessment, containment, recovery):
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "playbook": "OT事件响应",
        "incident_assessment": assessment,
        "containment_steps": containment,
        "recovery_plan": recovery,
        "regulatory_notifications": [
            "CISA ICS-CERT（关键基础设施72小时内）",
            "行业特定ISAC通知",
        ] if assessment["safety_impact"] else [],
    }


def main():
    parser = argparse.ArgumentParser(description="OT事件响应剧本代理")
    parser.add_argument("--incident-type", required=True, choices=list(OT_INCIDENT_TYPES.keys()))
    parser.add_argument("--affected-assets", help="列出受影响资产的JSON文件")
    parser.add_argument("--output", default="ot_ir_playbook.json")
    args = parser.parse_args()

    assets = []
    if args.affected_assets:
        with open(args.affected_assets) as f:
            assets = json.load(f)

    assessment = assess_incident(args.incident_type, assets)
    containment = generate_containment_steps(args.incident_type, assessment)
    recovery = generate_recovery_plan(args.incident_type, assets)
    report = generate_report(assessment, containment, recovery)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("OT IR: %s, 严重程度 %s, 安全影响: %s",
                args.incident_type, assessment["escalated_severity"], assessment["safety_impact"])
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
