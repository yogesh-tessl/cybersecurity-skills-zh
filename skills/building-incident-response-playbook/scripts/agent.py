#!/usr/bin/env python3
"""用于构建和管理事件响应手册的 Agent。"""

import os
import json
import argparse
from datetime import datetime

import requests


PLAYBOOK_TYPES = {
    "ransomware": {
        "name": "勒索软件（Ransomware）事件响应",
        "trigger": "EDR 触发文件加密活动告警或检测到勒索说明",
        "severity_default": "P1",
        "phases": {
            "detection": [
                "EDR 对大规模文件加密的告警（CrowdStrike、SentinelOne）",
                "欺骗工具的金丝雀文件修改告警",
                "用户报告文件无法访问或发现勒索说明",
            ],
            "containment": [
                "通过 EDR 网络遏制隔离受影响主机",
                "在防火墙和 DNS 网络陷阱处封锁 C2 IP/域名",
                "在 Active Directory 中禁用已攻陷账户",
                "在交换机级别分段受影响的网络 VLAN",
            ],
            "eradication": [
                "识别勒索软件变种和初始访问向量",
                "清除持久化机制（计划任务、服务、注册表）",
                "使用 EDR 威胁狩猎对企业进行 IOC 扫描",
                "如适用，修补已被利用的漏洞",
            ],
            "recovery": [
                "从已验证的干净备份中恢复（先测试完整性）",
                "从黄金镜像重建已攻陷系统",
                "重新启用账户，强制密码重置和 MFA",
                "恢复后对已恢复系统监控 72 小时",
            ],
        },
    },
    "phishing": {
        "name": "钓鱼（Phishing）事件响应",
        "trigger": "用户通过 abuse 邮箱或钓鱼按钮报告",
        "severity_default": "P2",
        "phases": {
            "detection": [
                "用户向 abuse@company.com 或钓鱼报告按钮举报",
                "电子邮件网关对可疑附件/链接的告警",
                "SIEM 对同一发件人多次报告的关联",
            ],
            "containment": [
                "从所有邮箱中隔离钓鱼邮件（O365 清除或 Exchange）",
                "在电子邮件网关中封锁发件人域和 reply-to 地址",
                "如果凭据已输入：强制密码重置并撤销会话",
                "在 Web 代理处封锁恶意 URL",
            ],
            "eradication": [
                "提取 IOC（URL、哈希、发件人）并提交到威胁情报平台",
                "在邮件日志中搜索钓鱼邮件的所有收件人",
                "验证端点上未执行恶意软件载荷",
                "更新电子邮件过滤规则以捕获类似活动",
            ],
            "recovery": [
                "通知受影响用户并提供注意事项指导",
                "恢复任何被隔离的合法邮件（误报）",
                "为点击用户安排针对性的钓鱼意识培训",
            ],
        },
    },
    "data_breach": {
        "name": "数据泄露/外泄（Exfiltration）响应",
        "trigger": "DLP 告警、异常数据传输或外部通知",
        "severity_default": "P1",
        "phases": {
            "detection": [
                "敏感数据移动的 DLP 策略违规告警",
                "大规模出站传输的网络异常检测",
                "云访问代理（CASB）对未授权文件共享的告警",
            ],
            "containment": [
                "封锁外泄渠道（IP、域名、云服务）",
                "撤销已攻陷账户的访问权限",
                "保全受影响系统用于取证镜像",
                "联系法律顾问进行泄露通知评估",
            ],
            "eradication": [
                "确定范围：什么数据、多少数据、哪些系统",
                "识别根本原因和攻击向量",
                "清除攻击者访问权限和持久化",
                "审计对受影响数据存储的所有访问",
            ],
            "recovery": [
                "对受影响数据实施额外 DLP 控制",
                "重置对已泄露数据有访问权限的所有账户的凭据",
                "如涉及个人身份信息（PII）/受保护健康信息（PHI），执行泄露通知计划",
                "如网络安全保险要求，聘请外部取证公司",
            ],
        },
    },
}


def generate_playbook(playbook_type):
    """为给定事件类型生成结构化 IR 手册。"""
    template = PLAYBOOK_TYPES.get(playbook_type)
    if not template:
        return {"error": f"未知手册类型：{playbook_type}"}
    playbook = {
        "metadata": {
            "name": template["name"],
            "version": "1.0",
            "created": datetime.utcnow().isoformat(),
            "owner": "SOC 经理",
            "default_severity": template["severity_default"],
            "trigger": template["trigger"],
            "framework": "NIST SP 800-61r3",
        },
        "raci": {
            "detection": {"R": "SOC L1", "A": "SOC L2", "C": "IR 负责人", "I": ""},
            "containment": {"R": "SOC L2", "A": "IR 负责人", "C": "CISO", "I": "法律"},
            "eradication": {"R": "IR 负责人", "A": "CISO", "C": "IT 运营", "I": "管理层"},
            "recovery": {"R": "IT 运营", "A": "IR 负责人", "C": "业务负责人", "I": "CISO"},
            "post_incident": {"R": "IR 负责人", "A": "CISO", "C": "全员", "I": "高管"},
        },
        "phases": template["phases"],
        "escalation": {
            "P1": "立即：15 分钟内通知 IR 负责人 + CISO + 法律",
            "P2": "30 分钟内通知 IR 负责人",
            "P3": "4 小时内排队调查",
        },
        "communication": {
            "internal_cadence": "主动事件期间每 2 小时一次",
            "executive_update": "P1 宣布后 1 小时内",
            "regulatory": "涉及个人数据时 72 小时内（GDPR）",
        },
    }
    return playbook


def check_thehive_cases(thehive_url, api_key):
    """列出 TheHive 中的未关闭事件案例。"""
    headers = {"Authorization": f"Bearer {api_key}"}
    resp = requests.post(f"{thehive_url}/api/v1/query", headers=headers, json={
        "query": [
            {"_name": "listCase"},
            {"_name": "filter", "_field": "status", "_value": "Open"},
            {"_name": "sort", "_fields": [{"startDate": "desc"}]},
            {"_name": "page", "from": 0, "to": 50},
        ]
    })
    resp.raise_for_status()
    cases = []
    for c in resp.json():
        cases.append({
            "number": c.get("number"),
            "title": c.get("title"),
            "severity": c.get("severity"),
            "status": c.get("status"),
            "start_date": c.get("startDate"),
            "owner": c.get("owner"),
        })
    return cases


def calculate_ir_metrics(thehive_url, api_key, days=30):
    """从 TheHive 案例计算事件响应指标。"""
    headers = {"Authorization": f"Bearer {api_key}"}
    resp = requests.post(f"{thehive_url}/api/v1/query", headers=headers, json={
        "query": [
            {"_name": "listCase"},
            {"_name": "filter", "_field": "status", "_value": "Resolved"},
            {"_name": "page", "from": 0, "to": 500},
        ]
    })
    resp.raise_for_status()
    cases = resp.json()
    total_resolve_ms = 0
    count = 0
    for c in cases:
        if c.get("endDate") and c.get("startDate"):
            resolve_ms = c["endDate"] - c["startDate"]
            total_resolve_ms += resolve_ms
            count += 1
    avg_mttr_hours = (total_resolve_ms / count / 3600000) if count else 0
    return {"resolved_cases": count, "avg_mttr_hours": round(avg_mttr_hours, 1)}


def main():
    parser = argparse.ArgumentParser(description="事件响应手册 Agent")
    parser.add_argument("--playbook-type", choices=list(PLAYBOOK_TYPES.keys()))
    parser.add_argument("--thehive-url", default=os.getenv("THEHIVE_URL"))
    parser.add_argument("--thehive-key", default=os.getenv("THEHIVE_API_KEY"))
    parser.add_argument("--output", default="ir_playbook_output.json")
    parser.add_argument("--action", choices=[
        "generate", "list_cases", "metrics", "all_playbooks"
    ], default="generate")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat()}

    if args.action == "generate" and args.playbook_type:
        playbook = generate_playbook(args.playbook_type)
        report["playbook"] = playbook
        print(f"[+] 已生成手册：{playbook['metadata']['name']}")

    if args.action == "all_playbooks":
        report["playbooks"] = {}
        for ptype in PLAYBOOK_TYPES:
            report["playbooks"][ptype] = generate_playbook(ptype)
            print(f"[+] 已生成：{PLAYBOOK_TYPES[ptype]['name']}")

    if args.action == "list_cases" and args.thehive_url:
        cases = check_thehive_cases(args.thehive_url, args.thehive_key)
        report["open_cases"] = cases
        print(f"[+] 未关闭案例：{len(cases)}")

    if args.action == "metrics" and args.thehive_url:
        metrics = calculate_ir_metrics(args.thehive_url, args.thehive_key)
        report["metrics"] = metrics
        print(f"[+] 平均 MTTR：{metrics['avg_mttr_hours']} 小时，共 {metrics['resolved_cases']} 个案例")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 输出已保存到 {args.output}")


if __name__ == "__main__":
    main()
