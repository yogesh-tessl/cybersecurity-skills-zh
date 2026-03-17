#!/usr/bin/env python3
"""
Kubernetes RBAC 权限审计器

审计 RBAC 配置中的过度宽松角色、
危险权限组合及权限提升路径。
"""

import subprocess
import json
import sys
from dataclasses import dataclass, field

DANGEROUS_VERBS = {"*", "escalate", "bind", "impersonate"}
DANGEROUS_RESOURCES = {"*", "secrets", "pods", "clusterroles", "clusterrolebindings", "roles", "rolebindings"}
HIGH_RISK_COMBINATIONS = [
    ({"*"}, {"*"}, "CRITICAL", "对所有资源的通配符访问（等同于 cluster-admin）"),
    ({"create", "update", "patch"}, {"clusterrolebindings", "rolebindings"}, "CRITICAL", "可创建角色绑定进行权限提升"),
    ({"escalate"}, {"clusterroles", "roles"}, "CRITICAL", "可将角色权限提升至超出自身级别"),
    ({"impersonate"}, {"users", "groups", "serviceaccounts"}, "CRITICAL", "可伪装成任意身份"),
    ({"get", "list", "watch"}, {"secrets"}, "HIGH", "可读取作用域内所有 Secret"),
    ({"create"}, {"pods"}, "HIGH", "可创建 Pod（部署工作负载）"),
    ({"create"}, {"pods/exec"}, "HIGH", "可 exec 进入 Pod（命令执行）"),
    ({"delete"}, {"pods", "nodes", "namespaces"}, "HIGH", "可删除关键资源"),
]


@dataclass
class RBACFinding:
    resource_type: str
    resource_name: str
    namespace: str
    severity: str
    issue: str
    details: str
    remediation: str


@dataclass
class RBACAuditReport:
    findings: list = field(default_factory=list)
    cluster_roles: int = 0
    roles: int = 0
    cluster_role_bindings: int = 0
    role_bindings: int = 0
    service_accounts: int = 0


def run_kubectl_json(args: list):
    cmd = ["kubectl"] + args + ["-o", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return None


def check_role_rules(rules: list, role_name: str, role_type: str, namespace: str, report: RBACAuditReport):
    """分析角色规则中的危险权限。"""
    for rule in rules:
        verbs = set(rule.get("verbs", []))
        resources = set(rule.get("resources", []))
        api_groups = rule.get("apiGroups", [])

        for req_verbs, req_resources, severity, description in HIGH_RISK_COMBINATIONS:
            verb_match = "*" in verbs or bool(verbs & req_verbs)
            resource_match = "*" in resources or bool(resources & req_resources)

            if verb_match and resource_match:
                report.findings.append(RBACFinding(
                    resource_type=role_type,
                    resource_name=role_name,
                    namespace=namespace,
                    severity=severity,
                    issue=description,
                    details=f"verbs={list(verbs)}, resources={list(resources)}, apiGroups={api_groups}",
                    remediation=f"将 {role_type} '{role_name}' 限制为最小所需权限"
                ))
                break


def audit_cluster_roles(report: RBACAuditReport):
    """审计所有 ClusterRole。"""
    print("[*] 正在审计 ClusterRole...")
    data = run_kubectl_json(["get", "clusterroles"])
    if not data:
        return

    items = data.get("items", [])
    report.cluster_roles = len(items)

    for cr in items:
        name = cr["metadata"]["name"]
        # 跳过已知系统角色
        if name.startswith("system:") and name not in ("system:aggregate-to-admin", "system:aggregate-to-edit"):
            continue

        rules = cr.get("rules", [])
        check_role_rules(rules, name, "ClusterRole", "cluster-wide", report)


def audit_roles(report: RBACAuditReport):
    """审计所有命名空间 Role。"""
    print("[*] 正在审计 Role...")
    data = run_kubectl_json(["get", "roles", "-A"])
    if not data:
        return

    items = data.get("items", [])
    report.roles = len(items)

    for role in items:
        name = role["metadata"]["name"]
        namespace = role["metadata"]["namespace"]
        rules = role.get("rules", [])
        check_role_rules(rules, name, "Role", namespace, report)


def audit_bindings(report: RBACAuditReport):
    """审计 ClusterRoleBinding 中的危险主体分配。"""
    print("[*] 正在审计 ClusterRoleBinding...")

    data = run_kubectl_json(["get", "clusterrolebindings"])
    if not data:
        return

    items = data.get("items", [])
    report.cluster_role_bindings = len(items)

    dangerous_subjects = {"system:anonymous", "system:unauthenticated"}
    admin_roles = {"cluster-admin", "admin", "edit"}

    for crb in items:
        name = crb["metadata"]["name"]
        role_ref = crb.get("roleRef", {}).get("name", "")
        subjects = crb.get("subjects", []) or []

        for subject in subjects:
            s_name = subject.get("name", "")
            s_kind = subject.get("kind", "")

            if s_name in dangerous_subjects and role_ref in admin_roles:
                report.findings.append(RBACFinding(
                    resource_type="ClusterRoleBinding",
                    resource_name=name,
                    namespace="cluster-wide",
                    severity="CRITICAL",
                    issue=f"危险主体 '{s_name}' 绑定到 '{role_ref}'",
                    details=f"主体 {s_kind}/{s_name} 具有 {role_ref} 访问权限",
                    remediation=f"删除或限制 ClusterRoleBinding '{name}'"
                ))

            # 检查绑定到管理员角色的 system:authenticated
            if s_name == "system:authenticated" and role_ref in admin_roles:
                report.findings.append(RBACFinding(
                    resource_type="ClusterRoleBinding",
                    resource_name=name,
                    namespace="cluster-wide",
                    severity="CRITICAL",
                    issue=f"所有已认证用户具有 '{role_ref}' 访问权限",
                    details=f"用户组 system:authenticated 绑定到 {role_ref}",
                    remediation=f"删除绑定，使用特定用户/用户组绑定"
                ))


def audit_service_accounts(report: RBACAuditReport):
    """审计服务账户的过度授权。"""
    print("[*] 正在审计服务账户...")

    data = run_kubectl_json(["get", "serviceaccounts", "-A"])
    if not data:
        return

    items = data.get("items", [])
    report.service_accounts = len(items)

    # 检查具有非默认绑定的默认 SA
    crbs = run_kubectl_json(["get", "clusterrolebindings"])
    rbs = run_kubectl_json(["get", "rolebindings", "-A"])

    if crbs:
        for crb in crbs.get("items", []):
            for subject in crb.get("subjects", []) or []:
                if subject.get("kind") == "ServiceAccount" and subject.get("name") == "default":
                    report.findings.append(RBACFinding(
                        resource_type="ServiceAccount",
                        resource_name=f"default ({subject.get('namespace', 'unknown')})",
                        namespace=subject.get("namespace", "unknown"),
                        severity="HIGH",
                        issue=f"默认 SA 绑定到 ClusterRole '{crb['roleRef']['name']}'",
                        details="默认服务账户不应具有额外权限",
                        remediation="创建专用服务账户，删除默认 SA 绑定"
                    ))


def print_report(report: RBACAuditReport):
    print("\n" + "=" * 70)
    print("KUBERNETES RBAC 审计报告")
    print("=" * 70)
    print(f"ClusterRole 数量:        {report.cluster_roles}")
    print(f"Role 数量:               {report.roles}")
    print(f"ClusterRoleBinding 数量: {report.cluster_role_bindings}")
    print(f"RoleBinding 数量:        {report.role_bindings}")
    print(f"ServiceAccount 数量:     {report.service_accounts}")
    print(f"发现总数:                {len(report.findings)}")
    print("=" * 70)

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        findings = [f for f in report.findings if f.severity == severity]
        if findings:
            print(f"\n{severity}（{len(findings)} 条）:")
            print("-" * 70)
            for f in findings:
                print(f"  [{f.resource_type}] {f.resource_name}")
                print(f"    问题: {f.issue}")
                print(f"    详情: {f.details}")
                print(f"    修复: {f.remediation}")
                print()


def main():
    print("[*] Kubernetes RBAC 权限审计器\n")

    report = RBACAuditReport()
    audit_cluster_roles(report)
    audit_roles(report)
    audit_bindings(report)
    audit_service_accounts(report)
    print_report(report)

    output = {
        "summary": {
            "cluster_roles": report.cluster_roles,
            "roles": report.roles,
            "findings": len(report.findings),
        },
        "findings": [
            {"type": f.resource_type, "name": f.resource_name, "namespace": f.namespace,
             "severity": f.severity, "issue": f.issue, "remediation": f.remediation}
            for f in report.findings
        ],
    }

    with open("rbac_audit_report.json", "w") as f:
        json.dump(output, f, indent=2)
    print("[*] 报告已保存至 rbac_audit_report.json")

    critical = sum(1 for f in report.findings if f.severity == "CRITICAL")
    if critical > 0:
        print(f"\n[!] 发现 {critical} 个严重（CRITICAL）问题")
        sys.exit(1)


if __name__ == "__main__":
    main()
