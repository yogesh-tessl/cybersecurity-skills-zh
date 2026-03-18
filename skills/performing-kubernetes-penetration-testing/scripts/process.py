#!/usr/bin/env python3
"""
Kubernetes 渗透测试（Penetration Testing）自动化工具

对 Kubernetes 集群执行自动化安全检查，
包括 RBAC 枚举、Secret 暴露、网络策略缺口
和配置错误检测。
"""

import subprocess
import json
import sys
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class PentestFinding:
    category: str
    title: str
    severity: str
    details: str
    impact: str
    remediation: str
    mitre_id: str = ""


@dataclass
class PentestReport:
    findings: list = field(default_factory=list)
    cluster_info: dict = field(default_factory=dict)


def run_kubectl(args: list, timeout: int = 30) -> tuple:
    cmd = ["kubectl"] + args
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return -1, "", str(e)


def run_kubectl_json(args: list) -> Optional[dict]:
    rc, out, _ = run_kubectl(args + ["-o", "json"])
    if rc != 0 or not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def get_cluster_info(report: PentestReport):
    """收集集群基本信息。"""
    rc, version_out, _ = run_kubectl(["version", "--short"])
    if rc == 0:
        report.cluster_info["version"] = version_out

    rc, nodes_out, _ = run_kubectl(["get", "nodes", "-o", "wide", "--no-headers"])
    if rc == 0:
        report.cluster_info["nodes"] = len(nodes_out.split("\n"))

    rc, ns_out, _ = run_kubectl(["get", "namespaces", "--no-headers"])
    if rc == 0:
        report.cluster_info["namespaces"] = len(ns_out.split("\n"))


def test_anonymous_access(report: PentestReport):
    """测试匿名 API Server 访问。"""
    print("[*] 正在测试匿名 API 访问...")

    test_commands = [
        (["get", "namespaces"], "列出命名空间"),
        (["get", "pods", "-A"], "列出所有 Pod"),
        (["get", "secrets", "-A"], "列出所有 Secret"),
        (["get", "nodes"], "列出节点"),
    ]

    for cmd, description in test_commands:
        rc, out, err = run_kubectl(["--as=system:anonymous"] + cmd)
        if rc == 0 and "Forbidden" not in err:
            report.findings.append(PentestFinding(
                category="认证",
                title=f"允许匿名访问: {description}",
                severity="CRITICAL",
                details=f"匿名用户可以: {description}",
                impact="未认证用户可访问集群资源",
                remediation="禁用匿名认证: --anonymous-auth=false",
                mitre_id="T1078"
            ))


def test_rbac_misconfigurations(report: PentestReport):
    """检查过于宽松的 RBAC 配置。"""
    print("[*] 正在测试 RBAC 配置...")

    # 检查集群角色绑定中的危险主体
    crbs = run_kubectl_json(["get", "clusterrolebindings"])
    if crbs:
        for crb in crbs.get("items", []):
            name = crb["metadata"]["name"]
            role_ref = crb.get("roleRef", {}).get("name", "")
            subjects = crb.get("subjects", [])

            for subject in subjects:
                subject_name = subject.get("name", "")
                subject_kind = subject.get("kind", "")

                # 检查危险绑定
                dangerous_subjects = [
                    "system:anonymous",
                    "system:unauthenticated",
                    "system:authenticated",
                ]

                if subject_name in dangerous_subjects and role_ref in ("cluster-admin", "admin", "edit"):
                    report.findings.append(PentestFinding(
                        category="RBAC",
                        title=f"危险的 ClusterRoleBinding: {name}",
                        severity="CRITICAL",
                        details=f"主体 '{subject_name}' 绑定到角色 '{role_ref}'",
                        impact="匿名用户或所有已认证用户被授予广泛权限",
                        remediation=f"移除或限制 ClusterRoleBinding '{name}'",
                        mitre_id="T1078.004"
                    ))

    # 检查 ClusterRole 中的通配符权限
    cluster_roles = run_kubectl_json(["get", "clusterroles"])
    if cluster_roles:
        for cr in cluster_roles.get("items", []):
            name = cr["metadata"]["name"]
            if name.startswith("system:"):
                continue

            for rule in cr.get("rules", []):
                verbs = rule.get("verbs", [])
                resources = rule.get("resources", [])
                api_groups = rule.get("apiGroups", [])

                if "*" in verbs and "*" in resources:
                    report.findings.append(PentestFinding(
                        category="RBAC",
                        title=f"通配符 ClusterRole: {name}",
                        severity="HIGH",
                        details=f"角色对所有资源授予所有动词权限 (apiGroups: {api_groups})",
                        impact="实际上等同于 cluster-admin 级别的访问",
                        remediation="应用最小权限原则 - 明确指定动词和资源",
                        mitre_id="T1078.004"
                    ))


def test_secret_exposure(report: PentestReport):
    """检查暴露或保护不当的 Secret。"""
    print("[*] 正在测试 Secret 暴露情况...")

    secrets = run_kubectl_json(["get", "secrets", "-A"])
    if not secrets:
        return

    sa_token_count = 0
    opaque_count = 0

    for secret in secrets.get("items", []):
        secret_type = secret.get("type", "")
        name = secret["metadata"]["name"]
        namespace = secret["metadata"]["namespace"]

        if secret_type == "kubernetes.io/service-account-token":
            sa_token_count += 1

    # 检查环境变量中的 Secret
    pods = run_kubectl_json(["get", "pods", "-A"])
    if pods:
        for pod in pods.get("items", []):
            pod_name = pod["metadata"]["name"]
            pod_ns = pod["metadata"]["namespace"]

            for container in pod.get("spec", {}).get("containers", []):
                for env in container.get("env", []):
                    value = env.get("value", "")
                    name_env = env.get("name", "").upper()

                    # 检查硬编码的敏感值
                    sensitive_names = ["PASSWORD", "SECRET", "API_KEY", "TOKEN", "PRIVATE_KEY"]
                    if any(s in name_env for s in sensitive_names) and value and not env.get("valueFrom"):
                        report.findings.append(PentestFinding(
                            category="Secret",
                            title=f"Pod 环境变量中存在硬编码 Secret: {pod_ns}/{pod_name}",
                            severity="HIGH",
                            details=f"容器 '{container.get('name')}' 存在硬编码 '{name_env}'",
                            impact="Secret 在 Pod spec 中可见，可通过 API 访问",
                            remediation="使用 Kubernetes Secrets 或外部密钥存储",
                            mitre_id="T1552.007"
                        ))


def test_network_policies(report: PentestReport):
    """检查缺失或不充分的网络策略。"""
    print("[*] 正在测试网络策略...")

    namespaces = run_kubectl_json(["get", "namespaces"])
    if not namespaces:
        return

    for ns in namespaces.get("items", []):
        ns_name = ns["metadata"]["name"]
        if ns_name in ("kube-system", "kube-public", "kube-node-lease"):
            continue

        netpols = run_kubectl_json(["get", "networkpolicies", "-n", ns_name])
        if not netpols or not netpols.get("items"):
            report.findings.append(PentestFinding(
                category="网络",
                title=f"命名空间中无 NetworkPolicy: {ns_name}",
                severity="MEDIUM",
                details=f"命名空间 '{ns_name}' 没有网络策略",
                impact="所有 Pod 间流量均被允许（扁平网络）",
                remediation=f"在命名空间 '{ns_name}' 中创建默认拒绝 NetworkPolicy",
                mitre_id="T1046"
            ))


def test_pod_security(report: PentestReport):
    """检查不安全的 Pod 配置。"""
    print("[*] 正在测试 Pod 安全配置...")

    pods = run_kubectl_json(["get", "pods", "-A"])
    if not pods:
        return

    for pod in pods.get("items", []):
        pod_name = pod["metadata"]["name"]
        pod_ns = pod["metadata"]["namespace"]
        spec = pod.get("spec", {})

        # 跳过系统命名空间
        if pod_ns in ("kube-system", "kube-public", "falco-system"):
            continue

        # 检查 hostPID、hostNetwork、hostIPC
        if spec.get("hostPID"):
            report.findings.append(PentestFinding(
                category="Pod 安全",
                title=f"已启用 hostPID: {pod_ns}/{pod_name}",
                severity="CRITICAL",
                details="Pod 共享主机 PID 命名空间",
                impact="可查看并可能与宿主机进程交互",
                remediation="设置 hostPID: false",
                mitre_id="T1611"
            ))

        if spec.get("hostNetwork"):
            report.findings.append(PentestFinding(
                category="Pod 安全",
                title=f"已启用 hostNetwork: {pod_ns}/{pod_name}",
                severity="HIGH",
                details="Pod 共享主机网络命名空间",
                impact="可访问宿主机网络接口和服务",
                remediation="设置 hostNetwork: false",
                mitre_id="T1611"
            ))

        for container in spec.get("containers", []):
            sc = container.get("securityContext", {})
            c_name = container.get("name", "")

            if sc.get("privileged"):
                report.findings.append(PentestFinding(
                    category="Pod 安全",
                    title=f"特权容器: {pod_ns}/{pod_name}/{c_name}",
                    severity="CRITICAL",
                    details="容器以完整的宿主机权限运行",
                    impact="容器逃逸至宿主机极为容易",
                    remediation="设置 privileged: false，使用特定 capabilities",
                    mitre_id="T1611"
                ))

        # 检查 automountServiceAccountToken
        if spec.get("automountServiceAccountToken", True):
            sa = spec.get("serviceAccountName", "default")
            if sa == "default":
                report.findings.append(PentestFinding(
                    category="Pod 安全",
                    title=f"已挂载默认 SA Token: {pod_ns}/{pod_name}",
                    severity="LOW",
                    details="默认服务账号 Token 已自动挂载",
                    impact="Token 可在 /var/run/secrets/kubernetes.io/serviceaccount/token 访问",
                    remediation="设置 automountServiceAccountToken: false",
                    mitre_id="T1552.007"
                ))


def test_pss_enforcement(report: PentestReport):
    """检查命名空间上的 Pod Security Standards（PSS）执行情况。"""
    print("[*] 正在测试 PSS 执行情况...")

    namespaces = run_kubectl_json(["get", "namespaces"])
    if not namespaces:
        return

    for ns in namespaces.get("items", []):
        ns_name = ns["metadata"]["name"]
        labels = ns["metadata"].get("labels", {})

        if ns_name in ("kube-system", "kube-public", "kube-node-lease"):
            continue

        enforce = labels.get("pod-security.kubernetes.io/enforce")
        if not enforce:
            report.findings.append(PentestFinding(
                category="PSS",
                title=f"命名空间未执行 PSS: {ns_name}",
                severity="MEDIUM",
                details=f"命名空间 '{ns_name}' 缺少 PSA enforce 标签",
                impact="对 Pod 安全上下文没有内置限制",
                remediation=f"为命名空间添加标签 pod-security.kubernetes.io/enforce=baseline 或 restricted"
            ))
        elif enforce == "privileged":
            report.findings.append(PentestFinding(
                category="PSS",
                title=f"非系统命名空间使用 Privileged PSS: {ns_name}",
                severity="HIGH",
                details=f"命名空间 '{ns_name}' 允许特权 Pod",
                impact="对 Pod 配置没有任何限制",
                remediation="将 PSS enforce 级别更改为 baseline 或 restricted"
            ))


def print_report(report: PentestReport):
    """打印渗透测试结果。"""
    print("\n" + "=" * 70)
    print("KUBERNETES 渗透测试报告")
    print("=" * 70)

    if report.cluster_info:
        print(f"\n集群信息:")
        for k, v in report.cluster_info.items():
            print(f"  {k}: {v}")

    print(f"\n发现项总数: {len(report.findings)}")
    severity_counts = {}
    for f in report.findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        print(f"  {sev}: {severity_counts.get(sev, 0)}")

    print("=" * 70)

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        findings = [f for f in report.findings if f.severity == severity]
        if findings:
            print(f"\n{severity} 发现项:")
            print("-" * 70)
            for f in findings:
                print(f"  [{f.category}] {f.title}")
                print(f"    详情: {f.details}")
                print(f"    影响: {f.impact}")
                print(f"    修复: {f.remediation}")
                if f.mitre_id:
                    print(f"    MITRE: {f.mitre_id}")
                print()


def main():
    print("[*] Kubernetes 渗透测试工具")
    print("[*] 仅用于授权测试\n")

    report = PentestReport()

    get_cluster_info(report)
    test_anonymous_access(report)
    test_rbac_misconfigurations(report)
    test_secret_exposure(report)
    test_network_policies(report)
    test_pod_security(report)
    test_pss_enforcement(report)

    print_report(report)

    output = {
        "cluster_info": report.cluster_info,
        "summary": {
            "total_findings": len(report.findings),
            "critical": sum(1 for f in report.findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in report.findings if f.severity == "HIGH"),
            "medium": sum(1 for f in report.findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in report.findings if f.severity == "LOW"),
        },
        "findings": [
            {
                "category": f.category,
                "title": f.title,
                "severity": f.severity,
                "details": f.details,
                "impact": f.impact,
                "remediation": f.remediation,
                "mitre_id": f.mitre_id,
            }
            for f in report.findings
        ],
    }

    with open("k8s_pentest_report.json", "w") as f:
        json.dump(output, f, indent=2)
    print("[*] 报告已保存至 k8s_pentest_report.json")

    critical_count = output["summary"]["critical"]
    if critical_count > 0:
        print(f"\n[!] {critical_count} 个严重发现项需要立即处理")
        sys.exit(1)


if __name__ == "__main__":
    main()
