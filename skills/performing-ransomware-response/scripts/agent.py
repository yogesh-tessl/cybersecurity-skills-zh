#!/usr/bin/env python3
"""勒索软件响应 Agent。

在勒索软件事件响应期间自动执行勒索软件识别、影响评估、
备份验证、IOC 提取和恢复追踪。
"""

import requests
import json
import sys
import hashlib
import re
from pathlib import Path
from datetime import datetime
from collections import defaultdict


class RansomwareResponseAgent:
    """协助执行结构化的勒索软件事件响应。"""

    def __init__(self, case_id, output_dir):
        self.case_id = case_id
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.incident = {
            "case_id": case_id,
            "status": "active",
            "timeline": [],
        }

    def log_event(self, event_type, description, details=None):
        """向事件时间线添加带时间戳的事件。"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": event_type,
            "description": description,
        }
        if details:
            event["details"] = details
        self.incident["timeline"].append(event)

    def identify_ransomware(self, ransom_note_path=None, encrypted_file_path=None,
                            extension=None):
        """从勒索信、文件或扩展名识别勒索软件变体。"""
        identification = {
            "method": "manual",
            "extension": extension,
        }

        if ransom_note_path and Path(ransom_note_path).exists():
            note_content = Path(ransom_note_path).read_text(errors="ignore")
            identification["ransom_note"] = note_content[:2000]

            known_patterns = {
                "LockBit": ["lockbit", "LOCKBIT", "restore-my-files"],
                "BlackCat/ALPHV": ["ALPHV", "BlackCat", "RECOVER-"],
                "Royal": ["Royal", "royal_w"],
                "Akira": ["akira", ".akira"],
                "Play": [".play", "PLAY"],
                "Cl0p": ["CL0P", "clop"],
                "Rhysida": ["rhysida", "RHYSIDA"],
            }
            for family, patterns in known_patterns.items():
                for pattern in patterns:
                    if pattern in note_content:
                        identification["family"] = family
                        break

        if encrypted_file_path and Path(encrypted_file_path).exists():
            file_hash = hashlib.sha256(
                Path(encrypted_file_path).read_bytes()
            ).hexdigest()
            identification["encrypted_sample_hash"] = file_hash

        self.incident["identification"] = identification
        self.log_event("identification", f"勒索软件已识别: {identification.get('family', '未知')}")
        return identification

    def check_decryptor_availability(self, family):
        """检查 NoMoreRansom 和已知来源的免费解密器。"""
        known_decryptors = {
            "GandCrab": "https://www.nomoreransom.org/en/decryption-tools.html",
            "REvil": "https://www.nomoreransom.org/en/decryption-tools.html",
            "Maze": "https://www.nomoreransom.org/en/decryption-tools.html",
            "Shade": "https://www.nomoreransom.org/en/decryption-tools.html",
            "Jigsaw": "https://www.nomoreransom.org/en/decryption-tools.html",
        }
        has_decryptor = family in known_decryptors
        return {
            "family": family,
            "decryptor_available": has_decryptor,
            "source": known_decryptors.get(family, "暂无已知解密器"),
            "nomoreransom_url": "https://www.nomoreransom.org/en/decryption-tools.html",
            "id_ransomware_url": "https://id-ransomware.malwarehunterteam.com/",
        }

    def assess_impact(self, encrypted_hosts=0, total_hosts=0,
                      encrypted_servers=0, total_servers=0,
                      dc_affected=0, total_dcs=0,
                      data_exfiltrated_gb=0, ransom_amount="",
                      backup_status="unknown"):
        """评估勒索软件事件的范围和影响。"""
        assessment = {
            "encrypted_hosts": encrypted_hosts,
            "total_hosts": total_hosts,
            "host_impact_pct": round(encrypted_hosts / max(total_hosts, 1) * 100, 1),
            "encrypted_servers": encrypted_servers,
            "total_servers": total_servers,
            "dc_affected": dc_affected,
            "total_dcs": total_dcs,
            "data_exfiltrated_gb": data_exfiltrated_gb,
            "double_extortion": data_exfiltrated_gb > 0,
            "ransom_amount": ransom_amount,
            "backup_status": backup_status,
        }

        if backup_status == "clean":
            assessment["recommended_recovery"] = "从备份恢复"
        elif backup_status == "compromised":
            assessment["recommended_recovery"] = "从头重建"
        else:
            assessment["recommended_recovery"] = "先验证备份完整性"

        self.incident["impact_assessment"] = assessment
        self.log_event("impact_assessment", f"{encrypted_hosts}/{total_hosts} 个主机已加密")
        return assessment

    def generate_containment_checklist(self):
        """生成优先级排序的遏制检查清单。"""
        checklist = [
            {"priority": 1, "action": "将受影响网络段从核心基础设施断开",
             "status": "pending", "note": "拔网线，不要关机"},
            {"priority": 2, "action": "立即隔离所有域控制器",
             "status": "pending", "note": "如怀疑 GPO 部署"},
            {"priority": 3, "action": "禁用用于部署的受攻陷账号",
             "status": "pending"},
            {"priority": 4, "action": "阻断横向移动协议（SMB 445、RDP 3389、WinRM 5985-5986）",
             "status": "pending"},
            {"priority": 5, "action": "至少保留一台已加密系统运行，用于内存取证",
             "status": "pending", "note": "加密密钥可能在内存中"},
            {"priority": 6, "action": "验证离线备份完整性",
             "status": "pending"},
            {"priority": 7, "action": "启动事件响应保留协议和网络保险",
             "status": "pending"},
            {"priority": 8, "action": "通知法律顾问进行 OFAC 筛查和法规评估",
             "status": "pending"},
        ]
        self.incident["containment_checklist"] = checklist
        return checklist

    def generate_recovery_plan(self):
        """根据影响评估生成恢复计划。"""
        assessment = self.incident.get("impact_assessment", {})
        backup_status = assessment.get("backup_status", "unknown")

        steps = []
        if backup_status == "clean":
            steps = [
                "建立用于恢复操作的干净隔离网络段",
                "从干净介质重建域控制器",
                "重置所有用户和服务账号密码",
                "按优先顺序恢复服务器：认证服务 > DNS > DHCP > 业务应用",
                "通过重新镜像恢复工作站（不要文件级还原）",
                "从已验证干净备份恢复数据",
                "验证后重新连接到生产网络",
            ]
        else:
            steps = [
                "继续操作前验证备份完整性",
                "如无干净备份，评估从头重建方案",
                "在 NoMoreRansom.org 检查可用解密器",
                "咨询 IR 保留团队的恢复选项",
            ]

        plan = {
            "strategy": assessment.get("recommended_recovery", "待定"),
            "steps": steps,
            "post_recovery_hardening": [
                "在所有远程访问上强制执行 MFA",
                "实施 3-2-1-1-0 备份策略",
                "在服务器上部署应用白名单",
                "实施网络分段",
                "为本地管理员密码部署 LAPS",
                "在可能的情况下禁用 NTLM",
            ],
        }
        self.incident["recovery_plan"] = plan
        return plan

    def generate_report(self):
        """生成综合勒索软件事件报告。"""
        self.generate_containment_checklist()
        self.generate_recovery_plan()

        report = self.incident.copy()
        report["report_date"] = datetime.utcnow().isoformat()

        report_path = self.output_dir / f"{self.case_id}_ransomware_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法: agent.py <案例ID> [输出目录] [勒索信路径]")
        sys.exit(1)

    case_id = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "./ransomware_response"

    agent = RansomwareResponseAgent(case_id, output_dir)

    if len(sys.argv) > 3:
        agent.identify_ransomware(ransom_note_path=sys.argv[3])

    agent.assess_impact(
        encrypted_hosts=0, total_hosts=0,
        backup_status="unknown"
    )
    agent.generate_report()


if __name__ == "__main__":
    main()
