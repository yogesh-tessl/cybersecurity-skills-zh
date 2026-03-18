#!/usr/bin/env python3
"""
服务账户审计引擎（Service Account Audit Engine）

发现、分类并审计企业基础设施中的服务账户（service account）。
识别孤立账户、过度授权账户及不合规账户，并提供修复建议。
"""

import json
import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class ServiceAccount:
    """表示任意平台上的服务账户。"""
    account_id: str
    username: str
    platform: str  # ad, aws, azure, gcp, database, application
    account_type: str  # service, gmsa, iam_user, iam_role, service_principal, managed_identity
    owner: str = ""
    application: str = ""
    privilege_level: str = "standard"  # standard, elevated, admin, domain_admin
    password_last_set: Optional[str] = None
    last_logon: Optional[str] = None
    password_never_expires: bool = False
    interactive_logon_allowed: bool = False
    member_of_privileged_group: bool = False
    has_spn: bool = False
    status: str = "active"


@dataclass
class AuditFinding:
    severity: str
    category: str
    title: str
    details: str
    affected_accounts: List[str] = field(default_factory=list)
    remediation: str = ""


class ServiceAccountAuditor:
    """对服务账户进行安全合规审计。"""

    def __init__(self, password_max_age_days: int = 90, stale_threshold_days: int = 90):
        self.accounts: List[ServiceAccount] = []
        self.findings: List[AuditFinding] = []
        self.password_max_age = password_max_age_days
        self.stale_threshold = stale_threshold_days

    def load_accounts(self, accounts: List[Dict]):
        for a in accounts:
            self.accounts.append(ServiceAccount(**a))

    def audit_all(self) -> List[AuditFinding]:
        self.findings = []
        self._check_orphaned_accounts()
        self._check_password_age()
        self._check_stale_accounts()
        self._check_privilege_levels()
        self._check_interactive_logon()
        self._check_password_never_expires()
        self._check_kerberoastable()
        self._check_gmsa_candidates()
        return self.findings

    def _check_orphaned_accounts(self):
        orphaned = [a for a in self.accounts if not a.owner and a.status == "active"]
        if orphaned:
            self.findings.append(AuditFinding(
                severity="high",
                category="孤立账户（Orphaned Accounts）",
                title=f"{len(orphaned)} 个服务账户未分配所有者",
                details="没有所有者的账户无法被审查或维护。",
                affected_accounts=[f"{a.username}@{a.platform}" for a in orphaned],
                remediation="通过 CMDB/应用程序清单分配所有者。若找不到所有者则禁用账户。"
            ))

    def _check_password_age(self):
        now = datetime.datetime.now()
        stale_pwd = []
        for a in self.accounts:
            if a.status != "active" or a.account_type in ("gmsa", "managed_identity"):
                continue
            if a.password_last_set:
                try:
                    pwd_date = datetime.datetime.fromisoformat(a.password_last_set)
                    age = (now - pwd_date).days
                    if age > self.password_max_age:
                        stale_pwd.append(f"{a.username}@{a.platform}: {age} 天")
                except ValueError:
                    pass
            else:
                stale_pwd.append(f"{a.username}@{a.platform}: 密码年龄未知")

        if stale_pwd:
            self.findings.append(AuditFinding(
                severity="critical",
                category="密码年龄（Password Age）",
                title=f"{len(stale_pwd)} 个服务账户超过 {self.password_max_age} 天密码策略",
                details="过期密码增加凭据泄露风险。",
                affected_accounts=stale_pwd,
                remediation="立即轮换凭据。实施自动化轮换机制。"
            ))

    def _check_stale_accounts(self):
        now = datetime.datetime.now()
        stale = []
        for a in self.accounts:
            if a.status != "active":
                continue
            if a.last_logon:
                try:
                    last = datetime.datetime.fromisoformat(a.last_logon)
                    if (now - last).days > self.stale_threshold:
                        stale.append(a)
                except ValueError:
                    pass
            elif not a.last_logon:
                stale.append(a)

        if stale:
            self.findings.append(AuditFinding(
                severity="medium",
                category="僵尸账户（Stale Accounts）",
                title=f"{len(stale)} 个服务账户已超过 {self.stale_threshold} 天未活动",
                details="未使用的账户是无业务价值的攻击面。",
                affected_accounts=[f"{a.username}@{a.platform}" for a in stale],
                remediation="与应用程序所有者确认。若不再需要则禁用。"
            ))

    def _check_privilege_levels(self):
        over_priv = [a for a in self.accounts
                     if a.member_of_privileged_group and a.status == "active"]
        if over_priv:
            self.findings.append(AuditFinding(
                severity="critical",
                category="过度授权（Over-Privileged）",
                title=f"{len(over_priv)} 个服务账户属于特权组",
                details="具有管理员权限的服务账户是高价值攻击目标。",
                affected_accounts=[f"{a.username}@{a.platform} ({a.privilege_level})" for a in over_priv],
                remediation="降至最低所需权限。将凭据托管在 PAM 中。"
            ))

    def _check_interactive_logon(self):
        interactive = [a for a in self.accounts
                       if a.interactive_logon_allowed and a.status == "active"]
        if interactive:
            self.findings.append(AuditFinding(
                severity="high",
                category="交互式登录（Interactive Logon）",
                title=f"{len(interactive)} 个服务账户允许交互式登录",
                details="服务账户不应允许交互式/远程登录。",
                affected_accounts=[f"{a.username}@{a.platform}" for a in interactive],
                remediation="通过 GPO/策略禁止交互式登录。服务账户应仅以服务方式运行。"
            ))

    def _check_password_never_expires(self):
        never_exp = [a for a in self.accounts
                     if a.password_never_expires and a.account_type != "gmsa" and a.status == "active"]
        if never_exp:
            self.findings.append(AuditFinding(
                severity="high",
                category="密码策略（Password Policy）",
                title=f"{len(never_exp)} 个服务账户设置了密码永不过期",
                details="不过期的密码规避了轮换策略。",
                affected_accounts=[f"{a.username}@{a.platform}" for a in never_exp],
                remediation="迁移至 gMSA 或实施自动化 PAM 轮换。"
            ))

    def _check_kerberoastable(self):
        kerberoastable = [a for a in self.accounts
                          if a.has_spn and a.account_type == "service" and a.status == "active"]
        if kerberoastable:
            self.findings.append(AuditFinding(
                severity="high",
                category="Kerberoasting 攻击",
                title=f"{len(kerberoastable)} 个账户易受 Kerberoasting 攻击",
                details="拥有 SPN 的账户可被离线提取密码哈希。",
                affected_accounts=[f"{a.username}@{a.platform}" for a in kerberoastable],
                remediation="使用长密码（25+ 字符）。迁移至 gMSA。监控 Kerberoast 攻击。"
            ))

    def _check_gmsa_candidates(self):
        candidates = [a for a in self.accounts
                      if a.platform == "ad" and a.account_type == "service" and a.status == "active"]
        if candidates:
            self.findings.append(AuditFinding(
                severity="low",
                category="gMSA 迁移",
                title=f"{len(candidates)} 个 AD 服务账户适合迁移至 gMSA",
                details="组托管服务账户（Group Managed Service Accounts）提供自动密码轮换。",
                affected_accounts=[f"{a.username}" for a in candidates],
                remediation="评估每个账户的 gMSA 兼容性。制定迁移计划。"
            ))

    def generate_report(self) -> str:
        if not self.findings:
            self.audit_all()

        lines = [
            "=" * 70,
            "服务账户审计报告（SERVICE ACCOUNT AUDIT REPORT）",
            "=" * 70,
            f"报告日期: {datetime.datetime.now().isoformat()}",
            f"审计账户总数: {len(self.accounts)}",
            f"发现问题数: {len(self.findings)}",
            "-" * 70, ""
        ]

        by_platform = defaultdict(int)
        for a in self.accounts:
            by_platform[a.platform] += 1
        lines.append("平台分布:")
        for p, c in sorted(by_platform.items()):
            lines.append(f"  {p}: {c}")
        lines.append("")

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(self.findings, key=lambda x: sev_order.get(x.severity, 5)):
            lines.append(f"[{f.severity.upper()}] {f.title}")
            lines.append(f"  分类: {f.category}")
            lines.append(f"  {f.details}")
            if f.remediation:
                lines.append(f"  修复: {f.remediation}")
            if f.affected_accounts:
                for a in f.affected_accounts[:5]:
                    lines.append(f"    - {a}")
                if len(f.affected_accounts) > 5:
                    lines.append(f"    ... 及另外 {len(f.affected_accounts) - 5} 个")
            lines.append("")

        lines.append("=" * 70)
        critical = sum(1 for f in self.findings if f.severity == "critical")
        lines.append(f"总体结论: {'不通过（FAIL）' if critical else '通过但有发现（PASS WITH FINDINGS）'}")
        lines.append("=" * 70)
        return "\n".join(lines)


def main():
    auditor = ServiceAccountAuditor()
    auditor.load_accounts([
        {"account_id": "1", "username": "svc_backup", "platform": "ad", "account_type": "service",
         "owner": "ops-team", "application": "Veeam Backup", "privilege_level": "admin",
         "password_last_set": "2025-06-15", "last_logon": "2026-02-22",
         "password_never_expires": True, "member_of_privileged_group": True, "has_spn": True},
        {"account_id": "2", "username": "svc_monitoring", "platform": "ad", "account_type": "service",
         "owner": "", "application": "", "privilege_level": "standard",
         "password_last_set": "2024-08-01", "last_logon": "2025-03-01",
         "password_never_expires": True, "has_spn": True},
        {"account_id": "3", "username": "app-api-key", "platform": "aws", "account_type": "iam_user",
         "owner": "dev-team", "application": "Web API", "privilege_level": "elevated",
         "password_last_set": "2026-01-15", "last_logon": "2026-02-23"},
        {"account_id": "4", "username": "svc_sql_agent", "platform": "ad", "account_type": "service",
         "owner": "dba-team", "application": "SQL Server", "privilege_level": "admin",
         "password_last_set": "2026-02-20", "last_logon": "2026-02-23",
         "interactive_logon_allowed": True, "member_of_privileged_group": True},
    ])
    print(auditor.generate_report())


if __name__ == "__main__":
    main()
