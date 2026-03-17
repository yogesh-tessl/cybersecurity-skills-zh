#!/usr/bin/env python3
"""保护OT环境远程访问的代理。

管理具有MFA验证、会话录制、基于角色的访问策略、
供应商陪同要求和CIP-005合规审计的远程访问会话。
"""

import json
import hashlib
import sys
from pathlib import Path
from datetime import datetime, timedelta
from enum import Enum


class SessionState(str, Enum):
    PENDING = "pending_approval"
    APPROVED = "approved"
    ACTIVE = "active"
    TERMINATED = "terminated"
    EXPIRED = "expired"
    DENIED = "denied"


class UserRole(str, Enum):
    OT_OPERATOR = "ot_operator"
    OT_ENGINEER = "ot_engineer"
    VENDOR = "vendor"
    SECURITY = "security_analyst"


class OTRemoteAccessAgent:
    """管理OT环境的安全远程访问。"""

    def __init__(self, output_dir="./ot_remote_access"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.sessions = {}
        self.policies = {}
        self.audit_log = []

    def define_policy(self, role, allowed_targets, protocols, max_minutes):
        """为用户角色定义访问策略。"""
        self.policies[role] = {
            "allowed_targets": allowed_targets,
            "protocols": protocols,
            "max_duration_minutes": max_minutes,
            "requires_approval": role == UserRole.VENDOR,
            "requires_co_attendance": role == UserRole.VENDOR,
        }

    def request_session(self, user_id, role, source_ip, target, target_ip,
                        protocol, purpose):
        """请求新的远程访问会话。"""
        sid = hashlib.sha256(
            f"{user_id}{target_ip}{datetime.utcnow().isoformat()}".encode()
        ).hexdigest()[:16]

        policy = self.policies.get(role)
        if not policy:
            self._log("DENIED", user_id, target, "该角色无策略")
            return None, "该角色未定义策略"

        if target not in policy["allowed_targets"]:
            self._log("DENIED", user_id, target, "目标未授权")
            return None, f"{role} 未授权访问目标 {target}"

        if protocol not in policy["protocols"]:
            self._log("DENIED", user_id, target, f"协议 {protocol} 不允许")
            return None, f"未授权使用协议 {protocol}"

        session = {
            "session_id": sid,
            "user_id": user_id,
            "role": role,
            "source_ip": source_ip,
            "target": target,
            "target_ip": target_ip,
            "protocol": protocol,
            "purpose": purpose,
            "state": SessionState.PENDING if policy["requires_approval"] else SessionState.APPROVED,
            "mfa_verified": False,
            "created_at": datetime.utcnow().isoformat(),
            "max_duration": policy["max_duration_minutes"],
        }
        self.sessions[sid] = session
        self._log("REQUESTED", user_id, target, purpose)
        return sid, "会话已创建"

    def approve_session(self, sid, approver_id):
        """审批待审批的会话。"""
        s = self.sessions.get(sid)
        if not s or s["state"] != SessionState.PENDING:
            return False, "会话不在待审批状态"
        s["state"] = SessionState.APPROVED
        s["approved_by"] = approver_id
        self._log("APPROVED", approver_id, s["target"], f"会话 {sid}")
        return True, "已审批"

    def activate_session(self, sid, mfa_verified=True):
        """MFA验证后激活会话。"""
        s = self.sessions.get(sid)
        if not s or s["state"] != SessionState.APPROVED:
            return False, "未获审批"
        s["state"] = SessionState.ACTIVE
        s["mfa_verified"] = mfa_verified
        s["started_at"] = datetime.utcnow().isoformat()
        s["recording_path"] = f"/recordings/{sid}_{datetime.utcnow().strftime('%Y%m%d')}.mp4"
        self._log("ACTIVATED", s["user_id"], s["target"], f"MFA={'通过' if mfa_verified else '失败'}")
        return True, "已激活"

    def terminate_session(self, sid, reason="manual"):
        """终止活跃会话。"""
        s = self.sessions.get(sid)
        if not s:
            return False
        s["state"] = SessionState.TERMINATED
        s["ended_at"] = datetime.utcnow().isoformat()
        self._log("TERMINATED", s["user_id"], s["target"], reason)
        return True

    def check_expired(self):
        """查找并终止过期会话。"""
        expired = []
        now = datetime.utcnow()
        for sid, s in self.sessions.items():
            if s["state"] != SessionState.ACTIVE:
                continue
            started = datetime.fromisoformat(s["started_at"])
            if (now - started).total_seconds() > s["max_duration"] * 60:
                self.terminate_session(sid, "超过最大时长")
                expired.append(sid)
        return expired

    def audit_compliance(self):
        """检查CIP-005远程访问合规性。"""
        issues = []
        for sid, s in self.sessions.items():
            if s["state"] == SessionState.ACTIVE and not s["mfa_verified"]:
                issues.append({"session": sid, "issue": "活跃会话未MFA验证（CIP-005-7 R2.4）"})
            if s["role"] == UserRole.VENDOR:
                policy = self.policies.get(UserRole.VENDOR, {})
                if policy.get("requires_co_attendance") and "co_attendant" not in s:
                    issues.append({"session": sid, "issue": "供应商会话无陪同人员"})
        return issues

    def _log(self, event, user, target, detail):
        self.audit_log.append({
            "timestamp": datetime.utcnow().isoformat(),
            "event": event,
            "user": user,
            "target": target,
            "detail": detail,
        })

    def generate_report(self):
        compliance = self.audit_compliance()
        active = [s for s in self.sessions.values() if s["state"] == SessionState.ACTIVE]

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "total_sessions": len(self.sessions),
            "active_sessions": len(active),
            "compliance_issues": compliance,
            "sessions": list(self.sessions.values()),
            "audit_log": self.audit_log[-50:],
        }
        out = self.output_dir / "ot_remote_access_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    agent = OTRemoteAccessAgent()
    agent.define_policy(UserRole.OT_ENGINEER, ["HMI-01", "EWS-01", "HISTORIAN-01"],
                        ["RDP", "SSH"], 240)
    agent.define_policy(UserRole.VENDOR, ["DCS-EWS-01"], ["RDP"], 120)

    sid, msg = agent.request_session("vendor_01", UserRole.VENDOR,
                                      "203.0.113.50", "DCS-EWS-01",
                                      "10.30.1.20", "RDP",
                                      "DCS固件更新 CR-2026-0045")
    if sid:
        agent.approve_session(sid, "ot_manager_01")
        agent.activate_session(sid)

    agent.generate_report()


if __name__ == "__main__":
    main()
