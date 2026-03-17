#!/usr/bin/env python3
"""Kubernetes RBAC 审计 Agent - 审计集群 RBAC 权限中的安全配置错误。"""

import json
import logging
import argparse
from datetime import datetime

from kubernetes import client, config

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DANGEROUS_VERBS = {"*", "create", "delete", "patch", "update", "escalate", "bind", "impersonate"}
DANGEROUS_RESOURCES = {"secrets", "pods/exec", "pods/attach", "serviceaccounts", "clusterroles", "clusterrolebindings", "roles", "rolebindings", "*"}


def load_kube_config(kubeconfig=None):
    """加载 Kubernetes 配置。"""
    if kubeconfig:
        config.load_kube_config(config_file=kubeconfig)
    else:
        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
    return client.RbacAuthorizationV1Api(), client.CoreV1Api()


def audit_cluster_roles(rbac_api):
    """审计 ClusterRole 中过度宽松的规则。"""
    findings = []
    roles = rbac_api.list_cluster_role()
    for role in roles.items:
        if role.metadata.name.startswith("system:"):
            continue
        for rule in (role.rules or []):
            verbs = set(rule.verbs or [])
            resources = set(rule.resources or [])
            api_groups = rule.api_groups or [""]
            if "*" in verbs and "*" in resources:
                findings.append({"role": role.metadata.name, "type": "ClusterRole", "issue": "完全通配符访问（*/*）", "severity": "critical", "rule": {"verbs": list(verbs), "resources": list(resources)}})
            elif verbs & DANGEROUS_VERBS and resources & DANGEROUS_RESOURCES:
                findings.append({"role": role.metadata.name, "type": "ClusterRole", "issue": f"危险权限：{verbs & DANGEROUS_VERBS} on {resources & DANGEROUS_RESOURCES}", "severity": "high", "rule": {"verbs": list(verbs), "resources": list(resources)}})
    logger.info("已审计 %d 个 ClusterRole，发现 %d 个问题", len(roles.items), len(findings))
    return findings


def audit_role_bindings(rbac_api):
    """审计 ClusterRoleBinding 中的过度权限授予。"""
    findings = []
    bindings = rbac_api.list_cluster_role_binding()
    for binding in bindings.items:
        if binding.metadata.name.startswith("system:"):
            continue
        role_ref = binding.role_ref
        subjects = binding.subjects or []
        for subject in subjects:
            if role_ref.name in ("cluster-admin", "admin") and subject.kind != "ServiceAccount":
                findings.append({"binding": binding.metadata.name, "role": role_ref.name, "subject": f"{subject.kind}/{subject.name}", "severity": "critical" if role_ref.name == "cluster-admin" else "high", "issue": f"{subject.kind} 绑定到 {role_ref.name}"})
            if subject.kind == "Group" and subject.name in ("system:unauthenticated", "system:authenticated"):
                findings.append({"binding": binding.metadata.name, "role": role_ref.name, "subject": subject.name, "severity": "critical", "issue": f"广泛用户组 {subject.name} 绑定到 {role_ref.name}"})
    return findings


def audit_service_accounts(core_api, rbac_api):
    """审计服务账户的默认令牌挂载和提升权限。"""
    findings = []
    sas = core_api.list_service_account_for_all_namespaces()
    for sa in sas.items:
        if sa.metadata.name == "default":
            if sa.automount_service_account_token is not False:
                findings.append({"namespace": sa.metadata.namespace, "service_account": "default", "issue": "默认 SA 自动挂载令牌", "severity": "medium"})
    return findings


def generate_report(role_findings, binding_findings, sa_findings):
    """生成 RBAC 审计报告。"""
    all_findings = role_findings + binding_findings + sa_findings
    critical = [f for f in all_findings if f.get("severity") == "critical"]
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_findings": len(all_findings),
        "critical": len(critical),
        "role_findings": role_findings,
        "binding_findings": binding_findings,
        "service_account_findings": sa_findings,
    }
    print(f"RBAC 报告：{len(all_findings)} 个发现（{len(critical)} 个严重）")
    return report


def main():
    parser = argparse.ArgumentParser(description="Kubernetes RBAC 审计 Agent")
    parser.add_argument("--kubeconfig", help="kubeconfig 文件路径")
    parser.add_argument("--output", default="rbac_report.json")
    args = parser.parse_args()

    rbac_api, core_api = load_kube_config(args.kubeconfig)
    role_findings = audit_cluster_roles(rbac_api)
    binding_findings = audit_role_bindings(rbac_api)
    sa_findings = audit_service_accounts(core_api, rbac_api)
    report = generate_report(role_findings, binding_findings, sa_findings)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
