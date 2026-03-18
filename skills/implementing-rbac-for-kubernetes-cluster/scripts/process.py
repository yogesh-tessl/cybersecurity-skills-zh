#!/usr/bin/env python3
"""
Kubernetes RBAC（基于角色的访问控制）审计器

分析 Kubernetes RBAC 配置，识别权限过度宽松的角色、
危险权限、不必要的 ClusterRoleBinding 以及
服务账号安全问题。
"""

import json
import datetime
from typing import Dict, List, Set
from dataclasses import dataclass, field


@dataclass
class K8sRole:
    """Kubernetes Role 或 ClusterRole。"""
    name: str
    namespace: str  # ClusterRole 为空
    is_cluster_role: bool
    rules: List[Dict] = field(default_factory=list)
    # 每条规则格式：{"apiGroups": [...], "resources": [...], "verbs": [...]}


@dataclass
class K8sBinding:
    """Kubernetes RoleBinding 或 ClusterRoleBinding。"""
    name: str
    namespace: str
    is_cluster_binding: bool
    role_ref: str
    role_ref_kind: str  # Role 或 ClusterRole
    subjects: List[Dict] = field(default_factory=list)
    # 每个 subject 格式：{"kind": "User/Group/ServiceAccount", "name": "...", "namespace": "..."}


@dataclass
class RBACFinding:
    severity: str
    category: str
    title: str
    description: str
    recommendation: str = ""
    affected_resources: List[str] = field(default_factory=list)


class KubernetesRBACAuditor:
    """审计 Kubernetes RBAC 安全问题。"""

    DANGEROUS_VERBS = {"*", "escalate", "bind", "impersonate"}
    SENSITIVE_RESOURCES = {"secrets", "roles", "clusterroles", "rolebindings",
                           "clusterrolebindings", "nodes", "persistentvolumes"}
    EXEC_RESOURCES = {"pods/exec", "pods/attach"}

    def __init__(self):
        self.roles: List[K8sRole] = []
        self.bindings: List[K8sBinding] = []
        self.findings: List[RBACFinding] = []

    def load_roles(self, roles: List[Dict]):
        for r in roles:
            self.roles.append(K8sRole(**r))

    def load_bindings(self, bindings: List[Dict]):
        for b in bindings:
            self.bindings.append(K8sBinding(**b))

    def audit_all(self) -> List[RBACFinding]:
        self.findings = []
        self._audit_wildcard_permissions()
        self._audit_dangerous_verbs()
        self._audit_cluster_admin_bindings()
        self._audit_service_account_bindings()
        self._audit_exec_permissions()
        self._audit_secret_access()
        self._audit_rbac_modification_permissions()
        return self.findings

    def _audit_wildcard_permissions(self):
        for role in self.roles:
            for rule in role.rules:
                if "*" in rule.get("resources", []) or "*" in rule.get("verbs", []):
                    scope = "ClusterRole" if role.is_cluster_role else f"命名空间 {role.namespace} 中的 Role"
                    self.findings.append(RBACFinding(
                        severity="critical",
                        category="通配符权限",
                        title=f"{scope} '{role.name}' 存在通配符权限",
                        description=f"资源：{rule.get('resources')}，动词：{rule.get('verbs')}。"
                                    "通配符授权违反最小权限原则。",
                        recommendation="将通配符替换为明确的资源和动词列表。",
                        affected_resources=[role.name]
                    ))

    def _audit_dangerous_verbs(self):
        for role in self.roles:
            for rule in role.rules:
                dangerous = set(rule.get("verbs", [])) & self.DANGEROUS_VERBS
                if dangerous and "*" not in dangerous:  # 通配符已单独捕获
                    self.findings.append(RBACFinding(
                        severity="critical",
                        category="危险动词",
                        title=f"'{role.name}' 中存在危险动词：{', '.join(dangerous)}",
                        description="escalate/bind 允许权限提升。"
                                    "impersonate 允许身份伪造。",
                        recommendation="删除危险动词，仅 cluster-admin 应具备这些权限。",
                        affected_resources=[role.name]
                    ))

    def _audit_cluster_admin_bindings(self):
        cluster_admin_bindings = [
            b for b in self.bindings
            if b.role_ref == "cluster-admin" and b.is_cluster_binding
        ]
        for binding in cluster_admin_bindings:
            for subject in binding.subjects:
                if subject.get("kind") == "ServiceAccount":
                    self.findings.append(RBACFinding(
                        severity="critical",
                        category="集群管理员",
                        title=f"服务账号绑定到 cluster-admin：{subject.get('name')}",
                        description=f"命名空间 '{subject.get('namespace', 'default')}' 中的"
                                    f"服务账号 '{subject.get('name')}' 拥有完整集群管理员权限。",
                        recommendation="创建专用 ClusterRole，仅赋予所需最小权限。",
                        affected_resources=[binding.name]
                    ))
                elif subject.get("kind") == "Group" and subject.get("name") not in (
                    "system:masters",
                ):
                    self.findings.append(RBACFinding(
                        severity="high",
                        category="集群管理员",
                        title=f"用户组绑定到 cluster-admin：{subject.get('name')}",
                        description=f"组 '{subject.get('name')}' 的所有成员均拥有完整集群管理员权限。",
                        recommendation="审查组成员。改用命名空间范围的角色。",
                        affected_resources=[binding.name]
                    ))

    def _audit_service_account_bindings(self):
        default_sa_bindings = []
        for binding in self.bindings:
            for subject in binding.subjects:
                if (subject.get("kind") == "ServiceAccount" and
                        subject.get("name") == "default"):
                    default_sa_bindings.append(binding)

        if default_sa_bindings:
            self.findings.append(RBACFinding(
                severity="high",
                category="服务账号",
                title=f"默认服务账号有 {len(default_sa_bindings)} 个自定义绑定",
                description="默认服务账号不应有额外权限。"
                            "所有未明确指定 SA 的 Pod 均使用默认 SA。",
                recommendation="为每个应用创建专用服务账号。"
                               "删除默认 SA 上的绑定。",
                affected_resources=[b.name for b in default_sa_bindings]
            ))

    def _audit_exec_permissions(self):
        for role in self.roles:
            for rule in role.rules:
                resources = set(rule.get("resources", []))
                exec_resources = resources & self.EXEC_RESOURCES
                if exec_resources:
                    self.findings.append(RBACFinding(
                        severity="high",
                        category="Pod Exec",
                        title=f"'{role.name}' 中存在 Pod exec/attach 权限",
                        description="pods/exec 允许在容器内执行命令，"
                                    "可被用于横向移动。",
                        recommendation="将 exec 访问权限限制为调试角色。"
                                       "在审计日志中监控 exec 使用情况。",
                        affected_resources=[role.name]
                    ))

    def _audit_secret_access(self):
        for role in self.roles:
            for rule in role.rules:
                resources = set(rule.get("resources", []))
                verbs = set(rule.get("verbs", []))
                if "secrets" in resources:
                    write_verbs = verbs & {"create", "update", "patch", "delete", "*"}
                    if write_verbs:
                        self.findings.append(RBACFinding(
                            severity="high",
                            category="Secret 访问",
                            title=f"'{role.name}' 中存在 Secret 写入权限",
                            description=f"对 secrets 的写入动词：{', '.join(write_verbs)}。"
                                        "这允许创建/修改 secrets。",
                            recommendation="将 secret 写入权限限制为操作员和 CI/CD 使用。",
                            affected_resources=[role.name]
                        ))

    def _audit_rbac_modification_permissions(self):
        rbac_resources = {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}
        for role in self.roles:
            if role.name in ("cluster-admin", "admin"):
                continue  # 跳过内置角色
            for rule in role.rules:
                resources = set(rule.get("resources", []))
                if resources & rbac_resources:
                    verbs = set(rule.get("verbs", []))
                    write_verbs = verbs & {"create", "update", "patch", "delete", "*"}
                    if write_verbs:
                        self.findings.append(RBACFinding(
                            severity="critical",
                            category="RBAC 修改",
                            title=f"'{role.name}' 中存在 RBAC 修改权限",
                            description=f"可修改 RBAC 对象：{resources & rbac_resources}。"
                                        "这将导致权限提升。",
                            recommendation="从非管理员角色中删除 RBAC 修改权限。",
                            affected_resources=[role.name]
                        ))

    def generate_report(self) -> str:
        if not self.findings:
            self.audit_all()

        lines = [
            "=" * 70,
            "KUBERNETES RBAC 审计报告",
            "=" * 70,
            f"报告日期：{datetime.datetime.now().isoformat()}",
            f"已审计角色/ClusterRole 数：{len(self.roles)}",
            f"已审计绑定数：{len(self.bindings)}",
            f"发现数：{len(self.findings)}",
            "-" * 70, ""
        ]

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(self.findings, key=lambda x: severity_order.get(x.severity, 5)):
            lines.append(f"[{f.severity.upper()}] {f.title}")
            lines.append(f"  类别：{f.category}")
            lines.append(f"  {f.description}")
            if f.recommendation:
                lines.append(f"  修复：{f.recommendation}")
            if f.affected_resources:
                lines.append(f"  受影响：{', '.join(f.affected_resources)}")
            lines.append("")

        critical = sum(1 for f in self.findings if f.severity == "critical")
        lines.append("=" * 70)
        lines.append(f"总体结论：{'失败' if critical else '通过'}")
        lines.append("=" * 70)
        return "\n".join(lines)


def main():
    auditor = KubernetesRBACAuditor()

    auditor.load_roles([
        {"name": "developer", "namespace": "app-team", "is_cluster_role": False,
         "rules": [
             {"apiGroups": ["", "apps"], "resources": ["pods", "deployments", "services"], "verbs": ["get", "list", "create", "update", "delete"]},
             {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]},
             {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}
         ]},
        {"name": "ci-deployer", "namespace": "", "is_cluster_role": True,
         "rules": [
             {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
         ]},
        {"name": "custom-admin", "namespace": "production", "is_cluster_role": False,
         "rules": [
             {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"], "verbs": ["create", "update", "delete"]},
             {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create", "update", "delete"]}
         ]},
    ])

    auditor.load_bindings([
        {"name": "ci-deployer-binding", "namespace": "", "is_cluster_binding": True,
         "role_ref": "cluster-admin", "role_ref_kind": "ClusterRole",
         "subjects": [{"kind": "ServiceAccount", "name": "ci-deployer", "namespace": "ci-cd"}]},
        {"name": "dev-binding", "namespace": "app-team", "is_cluster_binding": False,
         "role_ref": "developer", "role_ref_kind": "Role",
         "subjects": [{"kind": "Group", "name": "dev-team"}]},
        {"name": "default-elevated", "namespace": "app-team", "is_cluster_binding": False,
         "role_ref": "developer", "role_ref_kind": "Role",
         "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "app-team"}]},
    ])

    print(auditor.generate_report())


if __name__ == "__main__":
    main()
