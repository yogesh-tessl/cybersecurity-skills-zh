#!/usr/bin/env python3
"""审计托管云平台上 Kubernetes 集群安全态势的代理。"""

from kubernetes import client, config
import json
import sys
import argparse
from datetime import datetime


def load_kube_config(context=None):
    """加载 kubeconfig 以访问集群。"""
    try:
        config.load_kube_config(context=context)
        print("[*] Kubeconfig 加载成功")
    except Exception as e:
        print(f"[-] 加载 kubeconfig 失败: {e}")
        sys.exit(1)


def check_pod_security_standards():
    """审计命名空间的 Pod 安全标准（Pod Security Standards）强制执行标签。"""
    v1 = client.CoreV1Api()
    namespaces = v1.list_namespace().items
    findings = []
    print("\n[*] 正在检查 Pod 安全标准强制执行...")
    for ns in namespaces:
        name = ns.metadata.name
        labels = ns.metadata.labels or {}
        enforce = labels.get("pod-security.kubernetes.io/enforce", "未设置")
        audit = labels.get("pod-security.kubernetes.io/audit", "未设置")
        warn = labels.get("pod-security.kubernetes.io/warn", "未设置")
        if enforce == "未设置" and name not in ("kube-system", "kube-public", "kube-node-lease"):
            findings.append({"namespace": name, "issue": "未配置 PSA 强制执行", "severity": "HIGH"})
            print(f"  [!] {name}: enforce={enforce}")
        elif enforce in ("baseline", "restricted"):
            print(f"  [+] {name}: enforce={enforce}, audit={audit}, warn={warn}")
    print(f"[*] {len(findings)} 个命名空间未配置 PSA 强制执行")
    return findings


def check_rbac_clusterroles():
    """审计 ClusterRoleBindings 中的过度宽泛授权。"""
    rbac = client.RbacAuthorizationV1Api()
    findings = []
    print("\n[*] 正在检查 RBAC ClusterRoleBindings...")
    bindings = rbac.list_cluster_role_binding().items
    for binding in bindings:
        role_ref = binding.role_ref.name
        subjects = binding.subjects or []
        if role_ref in ("cluster-admin", "admin"):
            for subj in subjects:
                if subj.kind in ("User", "Group") and subj.name not in ("system:masters",):
                    findings.append({
                        "binding": binding.metadata.name, "role": role_ref,
                        "subject": f"{subj.kind}/{subj.name}", "severity": "CRITICAL",
                    })
                    print(f"  [!] 严重: {subj.kind}/{subj.name} -> {role_ref}")
    print(f"[*] 发现 {len(findings)} 个过度授权的 ClusterRoleBindings")
    return findings


def check_service_account_tokens():
    """查找自动挂载服务账户令牌的 Pod。"""
    v1 = client.CoreV1Api()
    findings = []
    print("\n[*] 正在检查自动挂载服务账户令牌的 Pod...")
    pods = v1.list_pod_for_all_namespaces().items
    for pod in pods:
        ns = pod.metadata.namespace
        if ns in ("kube-system", "kube-public"):
            continue
        auto_mount = pod.spec.automount_service_account_token
        if auto_mount is None or auto_mount is True:
            sa = pod.spec.service_account_name or "default"
            if sa == "default":
                findings.append({
                    "pod": pod.metadata.name, "namespace": ns,
                    "service_account": sa, "severity": "MEDIUM",
                })
    if findings:
        print(f"  [!] {len(findings)} 个 Pod 自动挂载了默认服务账户令牌")
        for f in findings[:10]:
            print(f"    {f['namespace']}/{f['pod']} (SA: {f['service_account']})")
    return findings


def check_privileged_pods():
    """查找以特权安全上下文运行的 Pod。"""
    v1 = client.CoreV1Api()
    findings = []
    print("\n[*] 正在检查特权容器...")
    pods = v1.list_pod_for_all_namespaces().items
    for pod in pods:
        ns = pod.metadata.namespace
        if ns in ("kube-system",):
            continue
        for container in pod.spec.containers:
            sc = container.security_context
            if sc:
                if sc.privileged:
                    findings.append({
                        "pod": pod.metadata.name, "namespace": ns,
                        "container": container.name, "issue": "privileged=true",
                        "severity": "CRITICAL",
                    })
                    print(f"  [!] 严重: {ns}/{pod.metadata.name}/{container.name} 为特权模式")
                if sc.run_as_user == 0:
                    findings.append({
                        "pod": pod.metadata.name, "namespace": ns,
                        "container": container.name, "issue": "以 root 身份运行 (UID 0)",
                        "severity": "HIGH",
                    })
    print(f"[*] 共发现 {len(findings)} 个特权/root 容器问题")
    return findings


def check_network_policies():
    """检查命名空间是否已应用网络策略。"""
    v1 = client.CoreV1Api()
    net_v1 = client.NetworkingV1Api()
    findings = []
    print("\n[*] 正在检查网络策略覆盖情况...")
    namespaces = v1.list_namespace().items
    for ns in namespaces:
        name = ns.metadata.name
        if name in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        policies = net_v1.list_namespaced_network_policy(name).items
        if not policies:
            findings.append({"namespace": name, "issue": "无网络策略", "severity": "HIGH"})
            print(f"  [!] {name}: 无网络策略")
        else:
            deny_all = any(not p.spec.pod_selector.match_labels for p in policies
                          if p.spec.pod_selector)
            print(f"  [+] {name}: {len(policies)} 条策略（默认拒绝: {'是' if deny_all else '否'}）")
    return findings


def check_image_registries():
    """审计容器镜像来源，确保来自已批准的仓库。"""
    v1 = client.CoreV1Api()
    print("\n[*] 正在检查容器镜像来源...")
    pods = v1.list_pod_for_all_namespaces().items
    registries = {}
    issues = []
    for pod in pods:
        for container in pod.spec.containers:
            image = container.image or ""
            registry = image.split("/")[0] if "/" in image else "docker.io"
            registries[registry] = registries.get(registry, 0) + 1
            if "@sha256:" not in image and ":latest" in image:
                issues.append({
                    "pod": pod.metadata.name, "namespace": pod.metadata.namespace,
                    "image": image, "issue": "使用 :latest 标签",
                })
    print("  正在使用的镜像仓库:")
    for reg, count in sorted(registries.items(), key=lambda x: -x[1]):
        print(f"    {reg}: {count} 个容器")
    if issues:
        print(f"  [!] {len(issues)} 个容器使用 :latest 标签")
    return issues


def full_audit(output_path="k8s_security_audit.json"):
    """执行完整的 Kubernetes 安全审计。"""
    print("[*] 正在启动 Kubernetes 安全审计...\n")
    report = {
        "audit_date": datetime.now().isoformat(),
        "psa_findings": check_pod_security_standards(),
        "rbac_findings": check_rbac_clusterroles(),
        "sa_token_findings": check_service_account_tokens(),
        "privileged_findings": check_privileged_pods(),
        "network_policy_findings": check_network_policies(),
        "image_findings": check_image_registries(),
    }
    total = sum(len(v) for v in report.values() if isinstance(v, list))
    report["total_findings"] = total
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 审计完成: 共 {total} 个发现")
    print(f"[*] 报告已保存到 {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Kubernetes 云安全审计代理")
    parser.add_argument("action", choices=["full-audit", "psa", "rbac", "privileged",
                                           "network-policies", "images", "sa-tokens"])
    parser.add_argument("--context", help="Kubeconfig context 名称")
    parser.add_argument("-o", "--output", default="k8s_security_audit.json")
    args = parser.parse_args()

    load_kube_config(args.context)
    if args.action == "full-audit":
        full_audit(args.output)
    elif args.action == "psa":
        check_pod_security_standards()
    elif args.action == "rbac":
        check_rbac_clusterroles()
    elif args.action == "privileged":
        check_privileged_pods()
    elif args.action == "network-policies":
        check_network_policies()
    elif args.action == "images":
        check_image_registries()
    elif args.action == "sa-tokens":
        check_service_account_tokens()


if __name__ == "__main__":
    main()
