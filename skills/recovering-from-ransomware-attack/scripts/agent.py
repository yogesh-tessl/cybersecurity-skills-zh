#!/usr/bin/env python3
"""勒索软件攻击恢复协调 Agent。

管理恢复工作流：备份验证、系统重建优先级排序、
凭据重置追踪，以及带时间线记录的恢复后验证清单。
"""

import json
import sys
from datetime import datetime
from pathlib import Path


RECOVERY_PRIORITY = [
    ("域控制器", "critical", "优先从干净介质重建"),
    ("DNS/DHCP 服务器", "critical", "网络功能必备"),
    ("认证服务", "critical", "SSO、MFA、RADIUS"),
    ("邮件服务器", "high", "恢复期间通信保障"),
    ("数据库服务器", "high", "从已验证干净备份还原"),
    ("应用服务器", "high", "业务关键应用"),
    ("文件服务器", "medium", "从备份还原数据"),
    ("工作站", "medium", "重装镜像，不做文件级还原"),
    ("打印服务器", "low", "核心服务恢复后重建"),
]


class RansomwareRecoveryAgent:
    """协调勒索软件攻击恢复流程。"""

    def __init__(self, case_id, output_dir="./recovery"):
        self.case_id = case_id
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.recovery = {
            "case_id": case_id, "status": "in_progress",
            "timeline": [], "systems": [], "checklists": {},
        }

    def log_event(self, event_type, description):
        self.recovery["timeline"].append({
            "timestamp": datetime.utcnow().isoformat(),
            "type": event_type, "description": description,
        })

    def verify_backup(self, backup_path, backup_type, last_verified=None):
        """记录备份验证状态。"""
        status = {
            "path": backup_path, "type": backup_type,
            "verified_date": last_verified or datetime.utcnow().isoformat(),
            "integrity": "pending",
        }
        if Path(backup_path).exists() if not backup_path.startswith("s3://") else True:
            status["integrity"] = "accessible"
        self.recovery.setdefault("backups", []).append(status)
        self.log_event("backup_check", f"已验证 {backup_type}：{backup_path}")
        return status

    def build_recovery_plan(self, clean_backup_available=True):
        """生成按优先级排序的系统恢复计划。"""
        systems = []
        for name, priority, note in RECOVERY_PRIORITY:
            systems.append({
                "system": name, "priority": priority, "note": note,
                "status": "pending", "recovery_method": (
                    "从备份还原" if clean_backup_available
                    else "从零重建"
                ),
            })
        self.recovery["systems"] = systems
        self.log_event("plan_created", f"恢复计划包含 {len(systems)} 个系统")
        return systems

    def update_system_status(self, system_name, status, notes=""):
        for sys_entry in self.recovery["systems"]:
            if sys_entry["system"] == system_name:
                sys_entry["status"] = status
                if notes:
                    sys_entry["recovery_notes"] = notes
                self.log_event("system_update",
                               f"{system_name}：{status}")
                return sys_entry
        return None

    def generate_credential_reset_checklist(self):
        """生成恢复后的凭据重置清单。"""
        checklist = [
            {"item": "重置 KRBTGT 密码（两次，间隔 12 小时）", "status": "pending",
             "priority": "critical"},
            {"item": "重置所有域管理员密码", "status": "pending",
             "priority": "critical"},
            {"item": "重置所有服务账户密码", "status": "pending",
             "priority": "critical"},
            {"item": "重置所有用户密码", "status": "pending",
             "priority": "high"},
            {"item": "吊销并重新颁发所有证书", "status": "pending",
             "priority": "high"},
            {"item": "轮换所有 API 密钥和令牌", "status": "pending",
             "priority": "high"},
            {"item": "重置云 IAM 凭据", "status": "pending",
             "priority": "high"},
            {"item": "部署 LAPS 管理本地管理员密码", "status": "pending",
             "priority": "medium"},
        ]
        self.recovery["checklists"]["credential_reset"] = checklist
        return checklist

    def generate_hardening_checklist(self):
        """恢复后加固建议清单。"""
        checklist = [
            {"item": "对所有远程访问强制启用 MFA", "status": "pending"},
            {"item": "实施 3-2-1-1-0 备份策略", "status": "pending"},
            {"item": "在所有终端部署 EDR", "status": "pending"},
            {"item": "启用 PowerShell 脚本块日志记录", "status": "pending"},
            {"item": "实施网络分段", "status": "pending"},
            {"item": "阻止工作站间 SMB 通信", "status": "pending"},
            {"item": "尽可能禁用 NTLM", "status": "pending"},
            {"item": "在服务器上部署应用程序白名单", "status": "pending"},
            {"item": "实施特权访问工作站", "status": "pending"},
        ]
        self.recovery["checklists"]["post_hardening"] = checklist
        return checklist

    def get_recovery_progress(self):
        """计算总体恢复进度。"""
        total = len(self.recovery["systems"])
        completed = sum(1 for s in self.recovery["systems"]
                        if s["status"] in ("recovered", "verified"))
        return {
            "total_systems": total,
            "recovered": completed,
            "progress_pct": round(completed / max(total, 1) * 100, 1),
        }

    def generate_report(self):
        self.generate_credential_reset_checklist()
        self.generate_hardening_checklist()
        progress = self.get_recovery_progress()

        report = {
            **self.recovery,
            "progress": progress,
            "report_date": datetime.utcnow().isoformat(),
        }
        report_path = self.output_dir / f"{self.case_id}_recovery.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(json.dumps(report, indent=2, default=str))
        return report


def main():
    case_id = sys.argv[1] if len(sys.argv) > 1 else "RAN-2025-001"
    agent = RansomwareRecoveryAgent(case_id)
    agent.build_recovery_plan(clean_backup_available=True)
    agent.generate_report()


if __name__ == "__main__":
    main()
