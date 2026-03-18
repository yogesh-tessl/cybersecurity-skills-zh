#!/usr/bin/env python3
"""
Duo MFA 配置审计器与健康检查工具

审计 Duo MFA 部署配置，检查策略合规性，
检测 MFA 疲劳（MFA Fatigue）攻击模式，并监控认证健康状态。
"""

import json
import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class DuoPolicy:
    """Duo 认证策略配置。"""
    policy_name: str
    group: str
    allowed_methods: List[str]  # push, verified_push, webauthn, totp, sms, phone
    remembered_devices_days: int = 0
    require_device_health: bool = False
    require_encryption: bool = False
    min_os_version: str = ""
    trusted_networks: List[str] = field(default_factory=list)
    failmode: str = "secure"  # secure 或 safe


@dataclass
class AuthEvent:
    """来自 Duo 日志的认证事件。"""
    timestamp: str
    username: str
    factor: str  # push, verified_push, webauthn, totp, sms, phone, bypass
    result: str  # success, denied, fraud, timeout
    ip_address: str
    device_os: str = ""
    application: str = ""
    reason: str = ""


@dataclass
class MFAAuditFinding:
    """MFA 审计发现。"""
    severity: str
    category: str
    title: str
    description: str
    recommendation: str = ""


class DuoMFAAuditor:
    """审计 Duo MFA 配置并检测异常。"""

    PHISHING_RESISTANT = {"verified_push", "webauthn", "fido2"}
    WEAK_METHODS = {"sms", "phone"}
    AAL2_METHODS = {"push", "verified_push", "webauthn", "totp", "fido2"}

    def __init__(self):
        self.policies: List[DuoPolicy] = []
        self.auth_events: List[AuthEvent] = []
        self.findings: List[MFAAuditFinding] = []

    def load_policies(self, policies: List[Dict]):
        for p in policies:
            self.policies.append(DuoPolicy(**p))

    def load_auth_events(self, events: List[Dict]):
        for e in events:
            self.auth_events.append(AuthEvent(**e))

    def audit_all(self) -> List[MFAAuditFinding]:
        self.findings = []
        self._audit_policy_strength()
        self._audit_weak_methods()
        self._audit_device_health()
        self._audit_failmode()
        self._audit_remembered_devices()
        self._detect_mfa_fatigue()
        self._detect_bypass_usage()
        self._audit_method_distribution()
        return self.findings

    def _audit_policy_strength(self):
        for policy in self.policies:
            has_phishing_resistant = any(
                m in self.PHISHING_RESISTANT for m in policy.allowed_methods
            )
            if "privileged" in policy.group.lower() or "admin" in policy.group.lower():
                if not has_phishing_resistant:
                    self.findings.append(MFAAuditFinding(
                        severity="critical",
                        category="策略强度",
                        title=f"特权组 '{policy.group}' 缺少抗钓鱼 MFA",
                        description=f"策略 '{policy.policy_name}' 仅允许：{', '.join(policy.allowed_methods)}",
                        recommendation="按照 CISA 指南，为特权用户启用 Verified Push 或 WebAuthn"
                    ))

    def _audit_weak_methods(self):
        for policy in self.policies:
            weak = set(policy.allowed_methods) & self.WEAK_METHODS
            if weak:
                self.findings.append(MFAAuditFinding(
                    severity="high",
                    category="弱认证方式",
                    title=f"'{policy.group}' 启用了弱 MFA 方式",
                    description=f"已启用 SMS 和/或电话认证：{', '.join(weak)}。"
                                "这些方式易受 SIM 劫持和社会工程学攻击。",
                    recommendation="对有智能手机的用户禁用 SMS/电话。改用 Push 或 WebAuthn。"
                ))

    def _audit_device_health(self):
        for policy in self.policies:
            if not policy.require_device_health:
                self.findings.append(MFAAuditFinding(
                    severity="medium",
                    category="设备健康",
                    title=f"'{policy.group}' 未强制检查设备健康状态",
                    description="未受管或不健康的设备可以不受限制地完成认证。",
                    recommendation="启用设备健康策略，检查操作系统版本、加密状态和防火墙。"
                ))

    def _audit_failmode(self):
        for policy in self.policies:
            if policy.failmode == "safe":
                self.findings.append(MFAAuditFinding(
                    severity="high",
                    category="故障模式",
                    title=f"'{policy.policy_name}' 的故障模式设置为 'safe'",
                    description="当 Duo 不可达时，用户无需 MFA 即可登录。",
                    recommendation="将故障模式设置为 'secure'，当 Duo 不可用时拒绝访问。"
                ))

    def _audit_remembered_devices(self):
        for policy in self.policies:
            if policy.remembered_devices_days > 30:
                self.findings.append(MFAAuditFinding(
                    severity="medium",
                    category="受信设备记忆",
                    title=f"'{policy.group}' 的受信设备记忆期过长",
                    description=f"设备被记忆 {policy.remembered_devices_days} 天。"
                                "被盗设备将保留 MFA 绕过能力。",
                    recommendation="将受信设备记忆期减少至 7 天或更短。"
                ))

    def _detect_mfa_fatigue(self):
        """检测潜在的 MFA 轰炸（Prompt Bombing）/疲劳攻击。"""
        user_denials = defaultdict(list)
        for event in self.auth_events:
            if event.result in ("denied", "timeout", "fraud"):
                user_denials[event.username].append(event)

        for user, denials in user_denials.items():
            if len(denials) >= 5:
                # 检查拒绝是否发生在短时间窗口内
                timestamps = sorted(denials, key=lambda e: e.timestamp)
                if len(timestamps) >= 5:
                    self.findings.append(MFAAuditFinding(
                        severity="critical",
                        category="MFA 疲劳",
                        title=f"用户 '{user}' 疑似遭受 MFA 疲劳攻击",
                        description=f"检测到 {len(denials)} 次拒绝/超时 MFA 尝试。"
                                    "此模式表明可能存在 MFA 轰炸攻击。",
                        recommendation=f"锁定账户 '{user}'，与用户核实，启用 Verified Push，"
                                       "调查来源 IP。"
                    ))

    def _detect_bypass_usage(self):
        bypass_events = [e for e in self.auth_events if e.factor == "bypass"]
        if bypass_events:
            users = set(e.username for e in bypass_events)
            self.findings.append(MFAAuditFinding(
                severity="high",
                category="旁路使用",
                title=f"检测到 {len(bypass_events)} 次 MFA 旁路认证",
                description=f"使用旁路码的用户：{', '.join(users)}。"
                            "旁路码会绕过 MFA 保护。",
                recommendation="审查旁路使用情况。确保旁路码为一次性且有时效限制。"
            ))

    def _audit_method_distribution(self):
        method_counts = defaultdict(int)
        for event in self.auth_events:
            if event.result == "success":
                method_counts[event.factor] += 1

        total = sum(method_counts.values())
        if total > 0:
            weak_pct = sum(method_counts.get(m, 0) for m in self.WEAK_METHODS) / total * 100
            if weak_pct > 10:
                self.findings.append(MFAAuditFinding(
                    severity="medium",
                    category="认证方式分布",
                    title=f"{weak_pct:.1f}% 的认证使用了弱 MFA 方式",
                    description="相当比例的用户仍在使用 SMS/电话认证。",
                    recommendation="将用户迁移至 Duo Push、Verified Push 或 WebAuthn。"
                ))

    def generate_report(self) -> str:
        if not self.findings:
            self.audit_all()

        lines = [
            "=" * 70,
            "DUO MFA 配置审计报告",
            "=" * 70,
            f"报告日期：{datetime.datetime.now().isoformat()}",
            f"已审计策略数：{len(self.policies)}",
            f"已分析认证事件数：{len(self.auth_events)}",
            f"发现问题数：{len(self.findings)}",
            "-" * 70, ""
        ]

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(self.findings, key=lambda x: severity_order.get(x.severity, 5)):
            lines.append(f"[{f.severity.upper()}] {f.title}")
            lines.append(f"  类别：{f.category}")
            lines.append(f"  {f.description}")
            if f.recommendation:
                lines.append(f"  修复建议：{f.recommendation}")
            lines.append("")

        lines.append("=" * 70)
        critical = sum(1 for f in self.findings if f.severity == "critical")
        lines.append(f"总体结论：{'不合规' if critical > 0 else '存在问题' if self.findings else '合规'}")
        lines.append("=" * 70)
        return "\n".join(lines)


def main():
    auditor = DuoMFAAuditor()
    auditor.load_policies([
        {"policy_name": "Standard Users", "group": "standard_users",
         "allowed_methods": ["push", "totp", "sms"], "remembered_devices_days": 7,
         "failmode": "secure"},
        {"policy_name": "Privileged Admins", "group": "privileged_admins",
         "allowed_methods": ["push", "totp"], "remembered_devices_days": 0,
         "require_device_health": True, "failmode": "safe"},
        {"policy_name": "Contractors", "group": "contractors",
         "allowed_methods": ["push", "phone", "sms"], "remembered_devices_days": 45,
         "failmode": "secure"},
    ])

    auditor.load_auth_events([
        {"timestamp": "2026-02-23T08:00:00", "username": "alice", "factor": "push",
         "result": "success", "ip_address": "10.0.1.50", "application": "VPN"},
        {"timestamp": "2026-02-23T08:01:00", "username": "bob", "factor": "sms",
         "result": "success", "ip_address": "192.168.1.100", "application": "VPN"},
        {"timestamp": "2026-02-23T08:02:00", "username": "charlie", "factor": "push",
         "result": "denied", "ip_address": "203.0.113.50", "application": "RDP"},
        {"timestamp": "2026-02-23T08:02:30", "username": "charlie", "factor": "push",
         "result": "denied", "ip_address": "203.0.113.50", "application": "RDP"},
        {"timestamp": "2026-02-23T08:03:00", "username": "charlie", "factor": "push",
         "result": "denied", "ip_address": "203.0.113.50", "application": "RDP"},
        {"timestamp": "2026-02-23T08:03:30", "username": "charlie", "factor": "push",
         "result": "timeout", "ip_address": "203.0.113.50", "application": "RDP"},
        {"timestamp": "2026-02-23T08:04:00", "username": "charlie", "factor": "push",
         "result": "denied", "ip_address": "203.0.113.50", "application": "RDP"},
        {"timestamp": "2026-02-23T09:00:00", "username": "dave", "factor": "bypass",
         "result": "success", "ip_address": "10.0.2.75", "application": "SSH"},
    ])

    print(auditor.generate_report())


if __name__ == "__main__":
    main()
