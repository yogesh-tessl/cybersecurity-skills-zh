#!/usr/bin/env python3
"""Cyber Kill Chain 分析代理，将事件映射到 Lockheed Martin 杀伤链阶段。"""

import json
import os
import sys
import datetime


KILL_CHAIN_PHASES = {
    1: {
        "name": "Reconnaissance",
        "description": "对手收集目标信息",
        "indicators": [
            "来自对手 IP 的 DNS 查询",
            "LinkedIn/社交媒体抓取",
            "对基础设施进行 Shodan/Censys 扫描",
            "分析职位发布以了解技术栈",
            "对组织域名进行 WHOIS 查询",
        ],
        "mitre_tactics": ["TA0043 - Reconnaissance"],
        "coas": {
            "detect": "监控来自单一来源的异常 DNS 查询和端口扫描",
            "deny": "限制公开信息，限制 DNS 区域传输",
            "disrupt": "在边界防火墙封锁扫描 IP",
            "degrade": "对侦察探测返回蜜罐响应",
            "deceive": "部署诱饵基础设施和虚假员工资料",
        },
    },
    2: {
        "name": "Weaponization",
        "description": "对手创建攻击工具（恶意软件 + 漏洞利用）",
        "indicators": [
            "恶意软件编译时间戳",
            "漏洞利用文档元数据",
            "样本中的构建工具工件",
            "复用之前攻击活动的基础设施",
        ],
        "mitre_tactics": ["TA0042 - Resource Development"],
        "coas": {
            "detect": "对手工具和 TTP 的威胁情报",
            "deny": "修补已知漏洞利用套件针对的漏洞",
            "disrupt": "不适用（发生在防御者可见性之外）",
            "degrade": "应用加固降低漏洞利用可靠性",
            "deceive": "分享欺骗性漏洞信息",
        },
    },
    3: {
        "name": "Delivery",
        "description": "对手将武器传输至目标",
        "indicators": [
            "带恶意附件的钓鱼邮件",
            "水坑下载 URL",
            "USB 设备插入事件",
            "供应链攻击工件",
            "水坑攻击网站修改",
        ],
        "mitre_tactics": ["TA0001 - Initial Access"],
        "coas": {
            "detect": "邮件安全网关告警，代理 URL 过滤告警",
            "deny": "封锁恶意附件、URL 过滤、USB 设备控制",
            "disrupt": "在投递前隔离可疑邮件",
            "degrade": "附件沙箱引爆延迟投递",
            "deceive": "在邮件附件中设置金丝雀文档",
        },
    },
    4: {
        "name": "Exploitation",
        "description": "对手利用漏洞执行代码",
        "indicators": [
            "应用日志中的 CVE 利用",
            "内存损坏崩溃转储",
            "Shellcode 执行工件",
            "漏洞利用套件落地页访问",
        ],
        "mitre_tactics": ["TA0002 - Execution"],
        "coas": {
            "detect": "EDR 行为检测、漏洞利用防护告警",
            "deny": "补丁管理、应用白名单",
            "disrupt": "ASLR、DEP、CFG 内存保护",
            "degrade": "沙箱化应用执行（受保护视图）",
            "deceive": "带假漏洞的蜜罐应用",
        },
    },
    5: {
        "name": "Installation",
        "description": "对手在目标上建立持久化",
        "indicators": [
            "新的计划任务或服务",
            "注册表 Run 键修改",
            "Web Shell 部署",
            "启动文件夹添加",
            "DLL 搜索顺序劫持",
        ],
        "mitre_tactics": ["TA0003 - Persistence", "TA0004 - Privilege Escalation"],
        "coas": {
            "detect": "Sysmon EventID 11/12/13，EDR 持久化监控",
            "deny": "应用白名单，UAC 强制执行",
            "disrupt": "实时文件完整性监控告警",
            "degrade": "限制对系统目录的写访问",
            "deceive": "金丝雀注册表键和文件系统诱饵",
        },
    },
    6: {
        "name": "Command & Control",
        "description": "对手与被攻陷系统通信",
        "indicators": [
            "固定间隔的信标流量",
            "DNS 隧道（高熵子域名查询）",
            "到新注册域名的 HTTPS",
            "已知 C2 框架特征",
        ],
        "mitre_tactics": ["TA0011 - Command and Control"],
        "coas": {
            "detect": "网络信标分析、JA3 指纹、DNS 监控",
            "deny": "DNS 黑洞、防火墙出站过滤",
            "disrupt": "TLS 检测以识别加密流量中的 C2",
            "degrade": "对可疑出站连接进行速率限制",
            "deceive": "C2 拦截和响应操纵",
        },
    },
    7: {
        "name": "Actions on Objectives",
        "description": "对手实现任务目标",
        "indicators": [
            "数据暂存和外泄",
            "横向移动到其他系统",
            "勒索软件加密活动",
            "破坏性操作（擦除恶意软件）",
            "凭据转储（LSASS 访问）",
        ],
        "mitre_tactics": ["TA0010 - Exfiltration", "TA0040 - Impact"],
        "coas": {
            "detect": "DLP 告警、异常数据传输、UEBA",
            "deny": "网络分段、数据分类控制",
            "disrupt": "隔离受攻陷系统，终止 C2 连接",
            "degrade": "静态加密敏感数据（攻击者只得到密文）",
            "deceive": "金丝雀文件和蜜罐凭据",
        },
    },
}


def map_event_to_phase(event_description):
    """将事件描述映射到最可能的杀伤链阶段。"""
    event_lower = event_description.lower()
    keyword_phase_map = {
        1: ["recon", "scan", "enumerat", "shodan", "whois", "dns lookup"],
        2: ["weaponiz", "builder", "compile", "payload creat"],
        3: ["phish", "email", "deliver", "download", "usb", "attachment", "watering hole"],
        4: ["exploit", "cve-", "buffer overflow", "shellcode", "rce"],
        5: ["persist", "scheduled task", "registry", "run key", "service install",
            "web shell", "backdoor", "startup"],
        6: ["beacon", "c2", "c&c", "command and control", "callback", "dns tunnel"],
        7: ["exfiltrat", "lateral", "ransomware", "encrypt", "data stag", "credential dump",
            "mimikatz", "wiper"],
    }
    scores = {phase: 0 for phase in range(1, 8)}
    for phase, keywords in keyword_phase_map.items():
        for kw in keywords:
            if kw in event_lower:
                scores[phase] += 1
    best_phase = max(scores, key=scores.get)
    if scores[best_phase] == 0:
        return None
    return best_phase


def analyze_incident(events):
    """分析事件列表并映射到杀伤链阶段。"""
    analysis = {phase: {"events": [], "detected": False, "completed": False}
                for phase in range(1, 8)}
    for event in events:
        phase = map_event_to_phase(event.get("description", ""))
        if phase:
            analysis[phase]["events"].append(event)
            analysis[phase]["completed"] = True
            if event.get("detected", False):
                analysis[phase]["detected"] = True
    return analysis


def generate_report(analysis):
    """生成杀伤链分析报告。"""
    report_lines = [
        "CYBER KILL CHAIN 分析报告",
        "=" * 50,
        f"生成时间: {datetime.datetime.utcnow().isoformat()}Z",
        "",
    ]
    deepest_phase = 0
    detection_phase = None
    for phase_num in range(1, 8):
        phase_data = analysis[phase_num]
        phase_info = KILL_CHAIN_PHASES[phase_num]
        if phase_data["completed"]:
            deepest_phase = phase_num
        if phase_data["detected"] and detection_phase is None:
            detection_phase = phase_num
        status = "已完成" if phase_data["completed"] else "未到达"
        if phase_data["detected"]:
            status += "（已检测）"
        report_lines.append(f"阶段 {phase_num}: {phase_info['name']} -> {status}")
        for evt in phase_data["events"]:
            report_lines.append(f"  - {evt.get('description', 'N/A')}")
    report_lines.extend([
        "",
        f"最深到达阶段: {deepest_phase} ({KILL_CHAIN_PHASES.get(deepest_phase, {}).get('name', 'N/A')})",
        f"首次检测阶段: {detection_phase or '无'}",
        "",
        "建议行动方案:",
    ])
    for phase_num in range(1, deepest_phase + 1):
        phase_info = KILL_CHAIN_PHASES[phase_num]
        report_lines.append(f"\n  阶段 {phase_num} - {phase_info['name']}:")
        for coa_type, coa_desc in phase_info["coas"].items():
            report_lines.append(f"    {coa_type.upper()}: {coa_desc}")
    return "\n".join(report_lines)


if __name__ == "__main__":
    print("=" * 60)
    print("Cyber Kill Chain 分析代理")
    print("Lockheed Martin 框架映射与 MITRE ATT&CK 集成")
    print("=" * 60)

    # 演示事件数据
    demo_events = [
        {"description": "Shodan scans detected from 203.0.113.50 targeting web servers",
         "timestamp": "2025-09-10T08:00:00Z", "detected": False},
        {"description": "Phishing email with malicious .docm attachment delivered to 5 users",
         "timestamp": "2025-09-11T09:15:00Z", "detected": False},
        {"description": "CVE-2023-23397 exploitation detected in Outlook process crash",
         "timestamp": "2025-09-11T09:20:00Z", "detected": False},
        {"description": "Scheduled task created for persistence by malware dropper",
         "timestamp": "2025-09-11T09:25:00Z", "detected": True},
        {"description": "C2 beacon detected to 185.220.101.42 on port 443",
         "timestamp": "2025-09-11T09:30:00Z", "detected": True},
    ]

    print("\n[*] 正在分析演示事件...")
    analysis = analyze_incident(demo_events)
    report = generate_report(analysis)
    print(f"\n{report}")
