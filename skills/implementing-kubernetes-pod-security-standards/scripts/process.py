#!/usr/bin/env python3
"""
Kubernetes Pod 安全标准（PSS）合规检查器

审计命名空间和工作负载的 PSS 执行级别，
并识别不合规的 Pod。
"""

import subprocess
import json
import sys
from dataclasses import dataclass, field


@dataclass
class PSSFinding:
    namespace: str
    resource: str
    level: str  # baseline, restricted
    violation: str
    severity: str  # CRITICAL, HIGH, MEDIUM
    remediation: str


@dataclass
class PSSReport:
    findings: list = field(default_factory=list)
    namespaces_audited: int = 0
    pods_audited: int = 0
    compliant_pods: int = 0
    non_compliant_pods: int = 0


def run_kubectl(args: list) -> tuple:
    """执行 kubectl 命令并返回解析后的 JSON。"""
    cmd = ["kubectl"] + args + ["-o", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return None, result.stderr
        return json.loads(result.stdout), None
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        return None, str(e)


def get_namespace_pss_labels(ns_data: dict) -> dict:
    """从命名空间元数据中提取 PSS 标签。"""
    labels = ns_data.get("metadata", {}).get("labels", {})
    return {
        "enforce": labels.get("pod-security.kubernetes.io/enforce", "not-set"),
        "audit": labels.get("pod-security.kubernetes.io/audit", "not-set"),
        "warn": labels.get("pod-security.kubernetes.io/warn", "not-set"),
        "enforce-version": labels.get("pod-security.kubernetes.io/enforce-version", "not-set"),
    }


def check_restricted_compliance(pod_spec: dict, pod_name: str, namespace: str) -> list:
    """根据 restricted PSS 配置文件检查 Pod 规范。"""
    findings = []
    containers = pod_spec.get("containers", []) + pod_spec.get("initContainers", [])
    pod_security_context = pod_spec.get("securityContext", {})

    # 检查 Pod 级别 runAsNonRoot
    pod_run_as_non_root = pod_security_context.get("runAsNonRoot", False)
    pod_run_as_user = pod_security_context.get("runAsUser")

    # 检查 Pod 级别 seccomp
    pod_seccomp = pod_security_context.get("seccompProfile", {})
    pod_seccomp_type = pod_seccomp.get("type", "")

    # 检查 hostNetwork、hostPID、hostIPC
    for host_ns in ["hostNetwork", "hostPID", "hostIPC"]:
        if pod_spec.get(host_ns, False):
            findings.append(PSSFinding(
                namespace=namespace,
                resource=pod_name,
                level="baseline",
                violation=f"已启用 {host_ns}",
                severity="CRITICAL",
                remediation=f"在 Pod 规范中将 {host_ns} 设置为 false"
            ))

    # 检查 hostPath 卷
    for vol in pod_spec.get("volumes", []):
        if "hostPath" in vol:
            findings.append(PSSFinding(
                namespace=namespace,
                resource=pod_name,
                level="baseline",
                violation=f"检测到 hostPath 卷 '{vol.get('name')}'",
                severity="HIGH",
                remediation="将 hostPath 替换为 emptyDir、PVC 或 configMap"
            ))

    for container in containers:
        c_name = container.get("name", "unknown")
        sc = container.get("securityContext", {})

        # 检查特权模式
        if sc.get("privileged", False):
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="baseline",
                violation="容器以特权模式运行",
                severity="CRITICAL",
                remediation="将 privileged 设置为 false，并使用特定 capabilities"
            ))

        # 检查 allowPrivilegeEscalation
        if sc.get("allowPrivilegeEscalation", True):
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="restricted",
                violation="allowPrivilegeEscalation 未明确设置为 false",
                severity="HIGH",
                remediation="将 allowPrivilegeEscalation 设置为 false"
            ))

        # 检查 runAsNonRoot
        c_run_as_non_root = sc.get("runAsNonRoot")
        c_run_as_user = sc.get("runAsUser")
        if not (c_run_as_non_root or pod_run_as_non_root):
            if not (c_run_as_user and c_run_as_user > 0) and not (pod_run_as_user and pod_run_as_user > 0):
                findings.append(PSSFinding(
                    namespace=namespace,
                    resource=f"{pod_name}/{c_name}",
                    level="restricted",
                    violation="容器可能以 root 运行（未设置 runAsNonRoot）",
                    severity="HIGH",
                    remediation="将 runAsNonRoot 设置为 true，并将 runAsUser 设置为非零值"
                ))

        # 检查 capabilities
        caps = sc.get("capabilities", {})
        drop_caps = [c.upper() for c in (caps.get("drop") or [])]
        add_caps = [c.upper() for c in (caps.get("add") or [])]

        if "ALL" not in drop_caps:
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="restricted",
                violation="未丢弃 capabilities（缺少 drop: ALL）",
                severity="HIGH",
                remediation="在 securityContext 中添加 capabilities: drop: ['ALL']"
            ))

        allowed_add = {"NET_BIND_SERVICE"}
        extra_caps = set(add_caps) - allowed_add
        if extra_caps:
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="restricted",
                violation=f"添加了不允许的 capabilities：{extra_caps}",
                severity="HIGH",
                remediation="在 restricted 配置文件中仅允许添加 NET_BIND_SERVICE"
            ))

        # 检查 seccomp
        c_seccomp = sc.get("seccompProfile", {})
        c_seccomp_type = c_seccomp.get("type", pod_seccomp_type)
        if c_seccomp_type not in ("RuntimeDefault", "Localhost"):
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="restricted",
                violation=f"seccomp 配置文件未设置或为 '{c_seccomp_type}'",
                severity="MEDIUM",
                remediation="将 seccompProfile.type 设置为 RuntimeDefault 或 Localhost"
            ))

        # 检查 readOnlyRootFilesystem（推荐项，非 PSS 强制要求）
        if not sc.get("readOnlyRootFilesystem", False):
            findings.append(PSSFinding(
                namespace=namespace,
                resource=f"{pod_name}/{c_name}",
                level="restricted",
                violation="根文件系统不是只读的（推荐项）",
                severity="MEDIUM",
                remediation="将 readOnlyRootFilesystem 设置为 true，并使用 emptyDir 作为可写路径"
            ))

    return findings


def audit_cluster(report: PSSReport):
    """审计所有命名空间和 Pod 的 PSS 合规情况。"""
    # 获取所有命名空间
    ns_data, err = run_kubectl(["get", "namespaces"])
    if ns_data is None:
        print(f"[!] 获取命名空间失败：{err}")
        return

    namespaces = ns_data.get("items", [])
    print(f"[*] 发现 {len(namespaces)} 个命名空间")

    for ns in namespaces:
        ns_name = ns["metadata"]["name"]
        pss_labels = get_namespace_pss_labels(ns)
        report.namespaces_audited += 1

        enforce_level = pss_labels["enforce"]
        print(f"\n[*] 命名空间：{ns_name}（enforce={enforce_level}）")

        # 标记未设置 PSS 执行级别的命名空间
        if enforce_level == "not-set":
            report.findings.append(PSSFinding(
                namespace=ns_name,
                resource="namespace",
                level="baseline",
                violation="未设置 PSS 执行标签",
                severity="HIGH" if ns_name not in ("kube-system", "kube-public", "kube-node-lease") else "MEDIUM",
                remediation=f"kubectl label namespace {ns_name} pod-security.kubernetes.io/enforce=baseline"
            ))

        # 获取命名空间中的 Pod
        pods_data, err = run_kubectl(["get", "pods", "-n", ns_name])
        if pods_data is None:
            continue

        pods = pods_data.get("items", [])
        for pod in pods:
            pod_name = pod["metadata"]["name"]
            pod_spec = pod.get("spec", {})
            report.pods_audited += 1

            pod_findings = check_restricted_compliance(pod_spec, pod_name, ns_name)
            if pod_findings:
                report.non_compliant_pods += 1
                report.findings.extend(pod_findings)
            else:
                report.compliant_pods += 1


def print_report(report: PSSReport):
    """打印审计结果。"""
    print("\n" + "=" * 70)
    print("KUBERNETES POD 安全标准审计报告")
    print("=" * 70)
    print(f"已审计命名空间数：    {report.namespaces_audited}")
    print(f"已审计 Pod 数：        {report.pods_audited}")
    print(f"合规 Pod 数：          {report.compliant_pods}")
    print(f"不合规 Pod 数：        {report.non_compliant_pods}")
    print(f"发现总数：             {len(report.findings)}")

    if report.pods_audited > 0:
        compliance_rate = (report.compliant_pods / report.pods_audited) * 100
        print(f"合规率：               {compliance_rate:.1f}%")

    print("=" * 70)

    # 按严重性分组
    for severity in ["CRITICAL", "HIGH", "MEDIUM"]:
        severity_findings = [f for f in report.findings if f.severity == severity]
        if severity_findings:
            print(f"\n{severity} 级发现（{len(severity_findings)} 项）：")
            print("-" * 70)
            for f in severity_findings:
                print(f"  [{f.namespace}] {f.resource}")
                print(f"    级别：{f.level} | 违规：{f.violation}")
                print(f"    修复：{f.remediation}")
                print()


def main():
    print("[*] Kubernetes Pod 安全标准合规检查器")
    print("[*] 正在对照 restricted 配置文件进行检查\n")

    report = PSSReport()
    audit_cluster(report)
    print_report(report)

    # 保存 JSON 报告
    output = {
        "summary": {
            "namespaces": report.namespaces_audited,
            "pods_audited": report.pods_audited,
            "compliant": report.compliant_pods,
            "non_compliant": report.non_compliant_pods,
        },
        "findings": [
            {
                "namespace": f.namespace,
                "resource": f.resource,
                "level": f.level,
                "violation": f.violation,
                "severity": f.severity,
                "remediation": f.remediation,
            }
            for f in report.findings
        ],
    }

    with open("pss_audit_report.json", "w") as f:
        json.dump(output, f, indent=2)
    print("[*] 报告已保存至 pss_audit_report.json")

    critical_high = [f for f in report.findings if f.severity in ("CRITICAL", "HIGH")]
    if critical_high:
        print(f"\n[!] {len(critical_high)} 项 CRITICAL/HIGH 发现需要处理")
        sys.exit(1)


if __name__ == "__main__":
    main()
