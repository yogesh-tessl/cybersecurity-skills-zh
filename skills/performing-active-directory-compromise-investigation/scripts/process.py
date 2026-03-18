"""
Active Directory 入侵调查脚本
分析 Windows 安全事件日志，识别 AD 入侵迹象，
包括 DCSync、黄金票据（Golden Ticket）、Kerberoasting 和横向移动。
"""

import json
import csv
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from pathlib import Path


class ADCompromiseInvestigator:
    """通过事件日志分析调查 Active Directory 入侵。"""

    # AD 调查关键事件 ID
    EVENT_IDS = {
        4624: "登录成功",
        4625: "登录失败",
        4648: "显式凭据登录",
        4662: "AD 对象操作",
        4768: "Kerberos TGT 请求（AS-REQ）",
        4769: "Kerberos 服务票据请求（TGS-REQ）",
        4771: "Kerberos 预认证失败",
        4776: "NTLM 凭据验证",
        5136: "目录对象已修改",
        5137: "目录对象已创建",
        4706: "信任关系已创建",
        4707: "信任关系已删除",
        4728: "成员已加入安全启用的全局组",
        4732: "成员已加入安全启用的本地组",
        4756: "成员已加入安全启用的通用组",
        4742: "计算机账户已更改",
        8222: "卷影副本已创建",
    }

    PRIVILEGED_GROUPS = [
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Account Operators",
        "Backup Operators",
        "DnsAdmins",
        "Group Policy Creator Owners",
        "Server Operators",
        "Print Operators",
        "Protected Users",
    ]

    DCSYNC_GUIDS = [
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
        "89e95b76-444d-4c62-991a-0facbeda640c",  # DS-Replication-Get-Changes-In-Filtered-Set
    ]

    def __init__(self, output_dir="ad_investigation_results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []
        self.compromised_accounts = set()
        self.lateral_movement_chain = []
        self.kerberos_anomalies = []
        self.privilege_escalations = []

    def parse_evtx_xml(self, xml_file):
        """解析导出的 Windows 事件日志 XML 文件。"""
        events = []
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

            for event_elem in root.findall(".//ns:Event", ns):
                event = self._extract_event_data(event_elem, ns)
                if event:
                    events.append(event)
        except ET.ParseError as e:
            print(f"[ERROR] {xml_file} XML 解析错误: {e}")
        return events

    def _extract_event_data(self, event_elem, ns):
        """从事件 XML 元素中提取结构化数据。"""
        system = event_elem.find("ns:System", ns)
        if system is None:
            return None

        event_id_elem = system.find("ns:EventID", ns)
        time_elem = system.find("ns:TimeCreated", ns)
        computer_elem = system.find("ns:Computer", ns)

        event = {
            "event_id": int(event_id_elem.text) if event_id_elem is not None else 0,
            "timestamp": time_elem.get("SystemTime", "") if time_elem is not None else "",
            "computer": computer_elem.text if computer_elem is not None else "",
            "data": {},
        }

        event_data = event_elem.find("ns:EventData", ns)
        if event_data is not None:
            for data in event_data.findall("ns:Data", ns):
                name = data.get("Name", "")
                value = data.text or ""
                event[" data"][name] = value

        return event

    def analyze_dcsync_activity(self, events):
        """通过分析复制权限使用情况检测 DCSync 攻击。"""
        print("[*] 正在分析 DCSync 活动...")
        dcsync_events = []

        for event in events:
            if event["event_id"] != 4662:
                continue
            properties = event["data"].get("Properties", "")
            for guid in self.DCSYNC_GUIDS:
                if guid.lower() in properties.lower():
                    subject = event["data"].get("SubjectUserName", "Unknown")
                    dcsync_events.append({
                        "timestamp": event["timestamp"],
                        "account": subject,
                        "computer": event["computer"],
                        "guid": guid,
                        "severity": "CRITICAL",
                        "description": f"DCSync 复制权限被 {subject} 使用",
                    })
                    self.compromised_accounts.add(subject)

        if dcsync_events:
            finding = {
                "category": "DCSync 攻击",
                "severity": "CRITICAL",
                "count": len(dcsync_events),
                "details": dcsync_events,
                "recommendation": "立即撤销非 DC 账户的复制权限。"
                                  "双重轮换 krbtgt 密码。重置所有域账户密码。",
            }
            self.findings.append(finding)
            print(f"  [!] 严重: 检测到 {len(dcsync_events)} 个 DCSync 事件！")
        else:
            print("  [+] 未检测到 DCSync 活动。")

        return dcsync_events

    def analyze_golden_ticket_indicators(self, events):
        """通过 Kerberos 异常检测黄金票据（Golden Ticket）使用迹象。"""
        print("[*] 正在分析黄金票据迹象...")
        golden_ticket_indicators = []

        tgt_requests = {}
        service_tickets = []

        for event in events:
            if event["event_id"] == 4768:
                account = event["data"].get("TargetUserName", "")
                tgt_requests[account] = event
            elif event["event_id"] == 4769:
                service_tickets.append(event)

        for ticket in service_tickets:
            account = ticket["data"].get("TargetUserName", "")
            encryption = ticket["data"].get("TicketEncryptionType", "")
            # RC4 加密（0x17）在应使用 AES 时出现，表明票据可能被伪造
            if encryption == "0x17":
                golden_ticket_indicators.append({
                    "timestamp": ticket["timestamp"],
                    "account": account,
                    "indicator": "服务票据使用 RC4 加密（应为 AES）",
                    "encryption_type": encryption,
                    "severity": "HIGH",
                })
            # 没有对应 TGT 请求的服务票据
            if account and account not in tgt_requests:
                golden_ticket_indicators.append({
                    "timestamp": ticket["timestamp"],
                    "account": account,
                    "indicator": "服务票据无对应 TGT 请求",
                    "severity": "CRITICAL",
                })

        if golden_ticket_indicators:
            finding = {
                "category": "黄金票据迹象",
                "severity": "CRITICAL",
                "count": len(golden_ticket_indicators),
                "details": golden_ticket_indicators,
                "recommendation": "立即双重轮换 krbtgt 密码。"
                                  "两次轮换之间等待完整复制完成。",
            }
            self.findings.append(finding)
            print(f"  [!] 严重: 检测到 {len(golden_ticket_indicators)} 个黄金票据迹象！")
        else:
            print("  [+] 未检测到黄金票据迹象。")

        return golden_ticket_indicators

    def analyze_kerberoasting(self, events):
        """通过分析批量服务票据请求检测 Kerberoasting 攻击。"""
        print("[*] 正在分析 Kerberoasting 活动...")
        tgs_requests_by_source = defaultdict(list)

        for event in events:
            if event["event_id"] != 4769:
                continue
            source_ip = event["data"].get("IpAddress", "")
            service_name = event["data"].get("ServiceName", "")
            encryption = event["data"].get("TicketEncryptionType", "")
            account = event["data"].get("TargetUserName", "")

            if service_name and not service_name.endswith("$"):
                tgs_requests_by_source[source_ip].append({
                    "timestamp": event["timestamp"],
                    "service": service_name,
                    "account": account,
                    "encryption": encryption,
                })

        kerberoasting_sources = []
        for source_ip, requests in tgs_requests_by_source.items():
            # 阈值：在短时间内请求超过 5 个不同服务票据
            unique_services = set(r["service"] for r in requests)
            if len(unique_services) >= 5:
                kerberoasting_sources.append({
                    "source_ip": source_ip,
                    "unique_services_requested": len(unique_services),
                    "total_requests": len(requests),
                    "services": list(unique_services)[:20],
                    "severity": "HIGH",
                })

        if kerberoasting_sources:
            finding = {
                "category": "Kerberoasting 活动",
                "severity": "HIGH",
                "count": len(kerberoasting_sources),
                "details": kerberoasting_sources,
                "recommendation": "重置目标服务账户密码。"
                                  "尽可能使用组托管服务账户（gMSA）。"
                                  "对服务账户强制使用长而复杂的密码。",
            }
            self.findings.append(finding)
            print(f"  [!] 高危: {len(kerberoasting_sources)} 个来源正在执行 Kerberoasting！")
        else:
            print("  [+] 未检测到 Kerberoasting 活动。")

        return kerberoasting_sources

    def analyze_pass_the_hash(self, events):
        """通过 NTLM 登录分析检测哈希传递（Pass-the-Hash）攻击。"""
        print("[*] 正在分析哈希传递迹象...")
        pth_indicators = []

        for event in events:
            if event["event_id"] != 4624:
                continue
            logon_type = event["data"].get("LogonType", "")
            auth_package = event["data"].get("AuthenticationPackageName", "")
            logon_process = event["data"].get("LogonProcessName", "")

            # Type 3（网络）+ NTLM + NtLmSsp = 可能的 PtH
            if logon_type == "3" and "NTLM" in auth_package and "NtLmSsp" in logon_process:
                account = event["data"].get("TargetUserName", "")
                source_ip = event["data"].get("IpAddress", "")
                workstation = event["data"].get("WorkstationName", "")

                pth_indicators.append({
                    "timestamp": event["timestamp"],
                    "account": account,
                    "source_ip": source_ip,
                    "workstation": workstation,
                    "severity": "HIGH",
                    "description": f"来自 {source_ip} 以 {account} 身份的 NTLM 网络登录",
                })

        if pth_indicators:
            finding = {
                "category": "哈希传递迹象",
                "severity": "HIGH",
                "count": len(pth_indicators),
                "details": pth_indicators[:50],
                "recommendation": "启用 Credential Guard。仅强制使用 NTLMv2。"
                                  "将特权账户加入 Protected Users 组。"
                                  "实施分层管理模型。",
            }
            self.findings.append(finding)
            print(f"  [!] 高危: 检测到 {len(pth_indicators)} 个哈希传递迹象！")
        else:
            print("  [+] 未检测到哈希传递迹象。")

        return pth_indicators

    def analyze_privilege_escalation(self, events):
        """检测未授权的特权组成员添加行为。"""
        print("[*] 正在分析通过组成员关系的权限提升...")
        escalations = []

        group_change_events = [4728, 4732, 4756]

        for event in events:
            if event["event_id"] not in group_change_events:
                continue
            group_name = event["data"].get("TargetUserName", "")
            member_added = event["data"].get("MemberName", "")
            changed_by = event["data"].get("SubjectUserName", "")

            for priv_group in self.PRIVILEGED_GROUPS:
                if priv_group.lower() in group_name.lower():
                    escalations.append({
                        "timestamp": event["timestamp"],
                        "group": group_name,
                        "member_added": member_added,
                        "changed_by": changed_by,
                        "computer": event["computer"],
                        "severity": "CRITICAL",
                    })

        self.privilege_escalations = escalations

        if escalations:
            finding = {
                "category": "特权组成员变更",
                "severity": "CRITICAL",
                "count": len(escalations),
                "details": escalations,
                "recommendation": "审查所有特权组成员变更。"
                                  "移除未授权成员。审计 AdminSDHolder。",
            }
            self.findings.append(finding)
            print(f"  [!] 严重: 检测到 {len(escalations)} 个特权组成员变更！")
        else:
            print("  [+] 未检测到可疑的特权组成员变更。")

        return escalations

    def analyze_lateral_movement(self, events):
        """通过认证模式映射横向移动链路。"""
        print("[*] 正在分析横向移动模式...")
        auth_chain = defaultdict(lambda: defaultdict(set))

        for event in events:
            if event["event_id"] != 4624:
                continue
            logon_type = event["data"].get("LogonType", "")
            if logon_type not in ("3", "10"):
                continue
            account = event["data"].get("TargetUserName", "")
            source_ip = event["data"].get("IpAddress", "")
            target = event["computer"]

            if source_ip and account and not account.endswith("$"):
                auth_chain[account][source_ip].add(target)

        movement_paths = []
        for account, sources in auth_chain.items():
            for source_ip, targets in sources.items():
                if len(targets) >= 3:
                    movement_paths.append({
                        "account": account,
                        "source_ip": source_ip,
                        "targets_accessed": list(targets),
                        "target_count": len(targets),
                        "severity": "HIGH" if len(targets) >= 5 else "MEDIUM",
                    })

        if movement_paths:
            finding = {
                "category": "横向移动模式",
                "severity": "HIGH",
                "count": len(movement_paths),
                "details": sorted(movement_paths, key=lambda x: x["target_count"], reverse=True)[:20],
                "recommendation": "调查横向移动范围较广的账户。"
                                  "实施网络分段。启用 Credential Guard。",
            }
            self.findings.append(finding)
            print(f"  [!] 高危: 检测到 {len(movement_paths)} 个横向移动模式！")
        else:
            print("  [+] 未检测到明显的横向移动模式。")

        return movement_paths

    def analyze_gpo_modifications(self, events):
        """检测可疑的组策略对象（GPO）修改行为。"""
        print("[*] 正在分析 GPO 修改...")
        gpo_changes = []

        for event in events:
            if event["event_id"] != 5136:
                continue
            object_class = event["data"].get("ObjectClass", "")
            if "grouppolicycontainer" in object_class.lower():
                changed_by = event["data"].get("SubjectUserName", "")
                attribute = event["data"].get("AttributeLDAPDisplayName", "")
                value = event["data"].get("AttributeValue", "")

                gpo_changes.append({
                    "timestamp": event["timestamp"],
                    "changed_by": changed_by,
                    "attribute": attribute,
                    "value": value[:200],
                    "computer": event["computer"],
                    "severity": "HIGH",
                })

        if gpo_changes:
            finding = {
                "category": "GPO 修改",
                "severity": "HIGH",
                "count": len(gpo_changes),
                "details": gpo_changes,
                "recommendation": "审查所有 GPO 变更，检查未授权修改。"
                                  "检查恶意计划任务、登录脚本和软件安装策略。",
            }
            self.findings.append(finding)
            print(f"  [!] 高危: 检测到 {len(gpo_changes)} 个 GPO 修改！")
        else:
            print("  [+] 未检测到 GPO 修改。")

        return gpo_changes

    def generate_report(self):
        """生成综合调查报告。"""
        report = {
            "investigation_report": "Active Directory 入侵调查",
            "generated_at": datetime.utcnow().isoformat(),
            "summary": {
                "total_findings": len(self.findings),
                "critical_findings": sum(1 for f in self.findings if f["severity"] == "CRITICAL"),
                "high_findings": sum(1 for f in self.findings if f["severity"] == "HIGH"),
                "compromised_accounts": list(self.compromised_accounts),
            },
            "findings": self.findings,
            "recommendations": self._generate_recommendations(),
        }

        report_path = self.output_dir / "ad_investigation_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2, default=str)

        print(f"\n[+] 报告已保存至 {report_path}")
        self._print_summary(report)
        return report

    def _generate_recommendations(self):
        """生成按优先级排序的修复建议。"""
        recommendations = []
        has_critical = any(f["severity"] == "CRITICAL" for f in self.findings)

        if has_critical:
            recommendations.append({
                "priority": 1,
                "action": "双重轮换 krbtgt 密码",
                "detail": "两次重置 krbtgt 并在轮换之间等待 AD 完整复制。"
                          "此操作将使所有 Kerberos 票据（包括黄金票据）失效。",
            })
            recommendations.append({
                "priority": 2,
                "action": "重置所有特权账户密码",
                "detail": "重置域管理员、企业管理员以及所有具有 SPN 的服务账户密码。",
            })

        if self.compromised_accounts:
            recommendations.append({
                "priority": 3,
                "action": "禁用并调查受损账户",
                "detail": f"需调查的账户: {', '.join(self.compromised_accounts)}",
            })

        recommendations.extend([
            {
                "priority": 4,
                "action": "实施分层管理模型",
                "detail": "分离 Tier 0（AD）、Tier 1（服务器）、Tier 2（工作站），"
                          "各层之间不复用凭据。",
            },
            {
                "priority": 5,
                "action": "部署高级监控",
                "detail": "启用 Microsoft Defender for Identity 或等效产品。"
                          "在所有域控制器上配置高级审计策略。",
            },
        ])

        return recommendations

    def _print_summary(self, report):
        """向控制台打印调查摘要。"""
        summary = report["summary"]
        print("\n" + "=" * 60)
        print("AD 入侵调查摘要")
        print("=" * 60)
        print(f"发现总数: {summary['total_findings']}")
        print(f"严重: {summary['critical_findings']}")
        print(f"高危: {summary['high_findings']}")
        print(f"受损账户: {len(summary['compromised_accounts'])}")
        if summary["compromised_accounts"]:
            for account in summary["compromised_accounts"]:
                print(f"  - {account}")
        print("=" * 60)

    def run_full_investigation(self, event_log_files):
        """执行完整的 AD 入侵调查。"""
        print("[*] 开始 Active Directory 入侵调查")
        print(f"[*] 正在处理 {len(event_log_files)} 个事件日志文件...")

        all_events = []
        for log_file in event_log_files:
            events = self.parse_evtx_xml(log_file)
            all_events.extend(events)
            print(f"  已从 {log_file} 解析 {len(events)} 个事件")

        print(f"[*] 待分析事件总数: {len(all_events)}")

        self.analyze_dcsync_activity(all_events)
        self.analyze_golden_ticket_indicators(all_events)
        self.analyze_kerberoasting(all_events)
        self.analyze_pass_the_hash(all_events)
        self.analyze_privilege_escalation(all_events)
        self.analyze_lateral_movement(all_events)
        self.analyze_gpo_modifications(all_events)

        return self.generate_report()


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Active Directory 入侵调查工具"
    )
    parser.add_argument(
        "log_files",
        nargs="+",
        help="要分析的 Windows 安全事件日志 XML 文件",
    )
    parser.add_argument(
        "-o", "--output",
        default="ad_investigation_results",
        help="调查结果输出目录",
    )

    args = parser.parse_args()

    investigator = ADCompromiseInvestigator(output_dir=args.output)
    report = investigator.run_full_investigation(args.log_files)

    if report["summary"]["critical_findings"] > 0:
        print("\n[!!!] 发现严重问题 - 需要立即采取行动")
        exit(1)


if __name__ == "__main__":
    main()
