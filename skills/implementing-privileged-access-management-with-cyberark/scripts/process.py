#!/usr/bin/env python3
"""
CyberArk PAM（特权访问管理）健康监控与审计脚本

监控 CyberArk 保险库健康状态，检查凭据轮换状态，
审计保险箱权限，并生成特权访问管理合规报告。
"""

import json
import datetime
import hashlib
from typing import Dict, List, Optional
from dataclasses import dataclass, field


@dataclass
class PrivilegedAccount:
    """保险库中的特权账号。"""
    account_id: str
    username: str
    address: str  # 目标系统
    platform_id: str
    safe_name: str
    account_type: str  # domain_admin, local_admin, service_account, dba, network
    last_rotation: Optional[str] = None
    last_verification: Optional[str] = None
    last_access: Optional[str] = None
    rotation_interval_days: int = 30
    status: str = "active"  # active, locked, failed_rotation, disabled


@dataclass
class SafeConfig:
    """CyberArk 保险箱配置。"""
    safe_name: str
    description: str
    members: List[Dict] = field(default_factory=list)  # {"user": "...", "role": "..."}
    retention_days: int = 365
    dual_control: bool = False
    require_reason: bool = True
    account_count: int = 0


@dataclass
class PAMAuditFinding:
    """PAM 审计发现。"""
    finding_id: str
    severity: str
    category: str
    title: str
    details: str
    affected_accounts: List[str] = field(default_factory=list)
    remediation: str = ""
    nist_control: str = ""


class CyberArkPAMAuditor:
    """审计 CyberArk PAM 配置与合规情况。"""

    ROTATION_POLICIES = {
        "domain_admin": 1,       # 天
        "local_admin": 3,
        "service_account": 30,
        "dba": 1,
        "network": 7,
        "cloud_iam": 90,
        "root": 3,
    }

    def __init__(self):
        self.accounts: List[PrivilegedAccount] = []
        self.safes: List[SafeConfig] = []
        self.findings: List[PAMAuditFinding] = []
        self.finding_counter = 0

    def load_accounts(self, accounts: List[Dict]):
        """加载特权账号进行审计。"""
        for acct in accounts:
            self.accounts.append(PrivilegedAccount(**acct))

    def load_safes(self, safes: List[Dict]):
        """加载保险箱配置进行审计。"""
        for safe in safes:
            self.safes.append(SafeConfig(**safe))

    def _next_finding_id(self) -> str:
        self.finding_counter += 1
        return f"PAM-{self.finding_counter:04d}"

    def audit_all(self) -> List[PAMAuditFinding]:
        """运行所有 PAM 审计检查。"""
        self.findings = []
        self.finding_counter = 0
        self._audit_rotation_compliance()
        self._audit_verification_status()
        self._audit_stale_accounts()
        self._audit_safe_permissions()
        self._audit_dual_control()
        self._audit_service_account_dependencies()
        self._audit_account_coverage()
        return self.findings

    def _audit_rotation_compliance(self):
        """检查凭据是否按策略进行了轮换。"""
        now = datetime.datetime.now()
        overdue_accounts = []

        for acct in self.accounts:
            if acct.status == "disabled":
                continue
            max_days = self.ROTATION_POLICIES.get(acct.account_type, 30)
            if acct.last_rotation:
                try:
                    last_rot = datetime.datetime.fromisoformat(acct.last_rotation)
                    days_since = (now - last_rot).days
                    if days_since > max_days:
                        overdue_accounts.append(
                            f"{acct.username}@{acct.address}（{acct.account_type}）："
                            f"距上次轮换 {days_since} 天，策略要求：{max_days} 天"
                        )
                except ValueError:
                    pass
            else:
                overdue_accounts.append(
                    f"{acct.username}@{acct.address}：从未轮换"
                )

        if overdue_accounts:
            self.findings.append(PAMAuditFinding(
                finding_id=self._next_finding_id(),
                severity="critical",
                category="凭据轮换",
                title=f"{len(overdue_accounts)} 个账号逾期未轮换",
                details="以下账号超出轮换策略要求：\n" +
                        "\n".join(f"  - {a}" for a in overdue_accounts),
                affected_accounts=[a.split("@")[0] for a in overdue_accounts],
                remediation="排查 CPM 轮换失败。检查对账账号。手动执行轮换。",
                nist_control="IA-5(1)"
            ))
        else:
            self.findings.append(PAMAuditFinding(
                finding_id=self._next_finding_id(),
                severity="info",
                category="凭据轮换",
                title="所有账号均在轮换策略范围内",
                details="所有活跃账号均已在其策略时间窗口内完成轮换。"
            ))

    def _audit_verification_status(self):
        """检查凭据验证状态。"""
        unverified = []
        now = datetime.datetime.now()

        for acct in self.accounts:
            if acct.status == "disabled":
                continue
            if not acct.last_verification:
                unverified.append(f"{acct.username}@{acct.address}：从未验证")
            else:
                try:
                    last_ver = datetime.datetime.fromisoformat(acct.last_verification)
                    days_since = (now - last_ver).days
                    if days_since > 7:
                        unverified.append(
                            f"{acct.username}@{acct.address}：距上次验证 {days_since} 天"
                        )
                except ValueError:
                    pass

        if unverified:
            self.findings.append(PAMAuditFinding(
                finding_id=self._next_finding_id(),
                severity="high",
                category="凭据验证",
                title=f"{len(unverified)} 个账号验证已过期",
                details="保险库凭据可能与目标系统不一致：\n" +
                        "\n".join(f"  - {u}" for u in unverified),
                remediation="运行 CPM 验证任务。检查目标系统连通性。",
                nist_control="IA-5(2)"
            ))

    def _audit_stale_accounts(self):
        """识别长期未被访问的账号。"""
        stale = []
        now = datetime.datetime.now()

        for acct in self.accounts:
            if acct.status == "disabled":
                continue
            if not acct.last_access:
                stale.append(f"{acct.username}@{acct.address}：从未从保险库访问")
            else:
                try:
                    last_acc = datetime.datetime.fromisoformat(acct.last_access)
                    days_since = (now - last_acc).days
                    if days_since > 90:
                        stale.append(
                            f"{acct.username}@{acct.address}：距上次访问 {days_since} 天"
                        )
                except ValueError:
                    pass

        if stale:
            self.findings.append(PAMAuditFinding(
                finding_id=self._next_finding_id(),
                severity="medium",
                category="僵尸账号",
                title=f"{len(stale)} 个账号 90 天以上未使用",
                details="以下账号可能是待注销候选：\n" +
                        "\n".join(f"  - {s}" for s in stale),
                remediation="与账号负责人确认。如不再需要，禁用或删除。",
                nist_control="AC-2(3)"
            ))

    def _audit_safe_permissions(self):
        """检查保险箱成员权限是否遵循最小权限原则。"""
        for safe in self.safes:
            admin_count = sum(1 for m in safe.members if m.get("role") == "admin")
            if admin_count > 3:
                self.findings.append(PAMAuditFinding(
                    finding_id=self._next_finding_id(),
                    severity="high",
                    category="保险箱权限",
                    title=f"保险箱 '{safe.safe_name}' 有 {admin_count} 名管理员",
                    details=f"保险箱 '{safe.safe_name}' 的管理员权限过多。"
                            "管理员角色具有完整控制权，包括成员管理。",
                    remediation="审查保险箱管理员，减少至所需最小数量（通常为 2 人）。",
                    nist_control="AC-6"
                ))

            for member in safe.members:
                if member.get("role") == "full_access":
                    self.findings.append(PAMAuditFinding(
                        finding_id=self._next_finding_id(),
                        severity="medium",
                        category="保险箱权限",
                        title=f"保险箱 '{safe.safe_name}' 存在完全访问授权",
                        details=f"用户 '{member.get('user')}' 对保险箱 '{safe.safe_name}' 具有完全访问权限。",
                        remediation="分配最小所需权限（检索、列出），而非完全访问权限。",
                        nist_control="AC-6(1)"
                    ))

    def _audit_dual_control(self):
        """检查敏感保险箱是否启用了双重控制。"""
        for safe in self.safes:
            if not safe.dual_control:
                high_priv_types = any(
                    acct.account_type in ("domain_admin", "root", "dba")
                    for acct in self.accounts if acct.safe_name == safe.safe_name
                )
                if high_priv_types:
                    self.findings.append(PAMAuditFinding(
                        finding_id=self._next_finding_id(),
                        severity="high",
                        category="双重控制",
                        title=f"高权限保险箱 '{safe.safe_name}' 未启用双重控制",
                        details=f"保险箱 '{safe.safe_name}' 包含高权限账号，"
                                "但凭据取出不要求双重控制审批。",
                        remediation="启用双重控制，要求在凭据取出前获得审批。",
                        nist_control="AC-5"
                    ))

    def _audit_service_account_dependencies(self):
        """检查可能存在轮换依赖关系的服务账号。"""
        service_accounts = [a for a in self.accounts if a.account_type == "service_account"]
        if service_accounts:
            rapid_rotation = [
                a for a in service_accounts
                if a.rotation_interval_days < 7
            ]
            if rapid_rotation:
                self.findings.append(PAMAuditFinding(
                    finding_id=self._next_finding_id(),
                    severity="medium",
                    category="服务账号轮换",
                    title=f"{len(rapid_rotation)} 个服务账号轮换频率过高",
                    details="轮换间隔 < 7 天的服务账号可能因依赖关系未妥善处理而造成应用中断。",
                    remediation="在高频轮换前确认应用依赖管理。"
                                "使用账号组进行协调轮换。",
                    nist_control="IA-5(1)"
                ))

    def _audit_account_coverage(self):
        """检查特权账号覆盖范围是否存在缺口。"""
        account_types = set(a.account_type for a in self.accounts)
        expected_types = {"domain_admin", "local_admin", "service_account", "dba", "network", "root"}
        missing = expected_types - account_types

        if missing:
            self.findings.append(PAMAuditFinding(
                finding_id=self._next_finding_id(),
                severity="medium",
                category="覆盖缺口",
                title=f"保险库中缺少 {', '.join(missing)} 类账号",
                details=f"以下账号类型未在保险库中找到：{', '.join(missing)}。"
                        "这些可能是未受管理的特权账号。",
                remediation="运行特权账号发现扫描。将缺失账号类型纳入管理。",
                nist_control="AC-2"
            ))

    def generate_report(self) -> str:
        """生成全面的 PAM 审计报告。"""
        if not self.findings:
            self.audit_all()

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(self.findings, key=lambda f: severity_order.get(f.severity, 5))

        lines = [
            "=" * 70,
            "CYBERARK PAM 审计报告",
            "=" * 70,
            f"报告日期：{datetime.datetime.now().isoformat()}",
            f"已审计账号总数：{len(self.accounts)}",
            f"已审计保险箱总数：{len(self.safes)}",
            f"发现总数：{len(self.findings)}",
            "-" * 70,
            ""
        ]

        by_severity = {}
        for f in sorted_findings:
            by_severity.setdefault(f.severity, []).append(f)

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = len(by_severity.get(sev, []))
            lines.append(f"  {sev.upper()}：{count}")
        lines.append("")

        for f in sorted_findings:
            icon = {"critical": "[!!!]", "high": "[!!]", "medium": "[!]", "low": "[~]", "info": "[i]"}.get(f.severity, "")
            lines.append(f"{icon} {f.finding_id} [{f.severity.upper()}] {f.title}")
            lines.append(f"    类别：{f.category}")
            lines.append(f"    {f.details}")
            if f.remediation:
                lines.append(f"    修复建议：{f.remediation}")
            if f.nist_control:
                lines.append(f"    NIST 控制项：{f.nist_control}")
            lines.append("")

        lines.append("=" * 70)
        critical_count = len(by_severity.get("critical", []))
        overall = "失败" if critical_count > 0 else "发现问题" if len(self.findings) > len(by_severity.get("info", [])) else "通过"
        lines.append(f"总体结论：{overall}")
        lines.append("=" * 70)

        return "\n".join(lines)


def main():
    """使用示例数据运行 PAM 审计。"""
    auditor = CyberArkPAMAuditor()

    sample_accounts = [
        {"account_id": "1", "username": "domain_admin01", "address": "dc01.corp.local",
         "platform_id": "WinDomain", "safe_name": "DomainAdmins", "account_type": "domain_admin",
         "last_rotation": "2026-02-20", "last_verification": "2026-02-22", "last_access": "2026-02-21"},
        {"account_id": "2", "username": "root", "address": "webserver01.corp.local",
         "platform_id": "UnixSSH", "safe_name": "LinuxRoot", "account_type": "root",
         "last_rotation": "2026-01-15", "last_verification": "2026-01-16"},
        {"account_id": "3", "username": "sa", "address": "sqlserver01.corp.local",
         "platform_id": "MSSQL", "safe_name": "DatabaseAdmins", "account_type": "dba",
         "last_rotation": "2026-02-22", "last_verification": "2026-02-22", "last_access": "2026-02-23"},
        {"account_id": "4", "username": "svc_backup", "address": "backup01.corp.local",
         "platform_id": "WinService", "safe_name": "ServiceAccounts", "account_type": "service_account",
         "last_rotation": "2026-02-01", "rotation_interval_days": 5},
        {"account_id": "5", "username": "admin", "address": "switch01.corp.local",
         "platform_id": "CiscoIOS", "safe_name": "NetworkDevices", "account_type": "network",
         "last_rotation": "2026-02-10", "last_verification": "2026-02-10"},
    ]

    sample_safes = [
        {"safe_name": "DomainAdmins", "description": "域管理员账号", "dual_control": True,
         "members": [{"user": "admin1", "role": "admin"}, {"user": "admin2", "role": "admin"}], "account_count": 5},
        {"safe_name": "LinuxRoot", "description": "Linux root 账号", "dual_control": False,
         "members": [{"user": "admin1", "role": "admin"}, {"user": "admin2", "role": "admin"},
                     {"user": "admin3", "role": "admin"}, {"user": "admin4", "role": "admin"}], "account_count": 20},
        {"safe_name": "ServiceAccounts", "description": "服务账号", "dual_control": False,
         "members": [{"user": "svc_team", "role": "full_access"}], "account_count": 50},
    ]

    auditor.load_accounts(sample_accounts)
    auditor.load_safes(sample_safes)
    report = auditor.generate_report()
    print(report)


if __name__ == "__main__":
    main()
