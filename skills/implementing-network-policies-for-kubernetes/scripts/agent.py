#!/usr/bin/env python3
"""Kubernetes 网络策略审计 Agent - 分析集群网络策略覆盖率并识别安全缺口。"""

import json
import argparse
import logging
import subprocess
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def kubectl_json(cmd):
    """执行 kubectl 命令并返回 JSON 输出。"""
    result = subprocess.run(
        ["kubectl"] + cmd + ["-o", "json"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        logger.error("kubectl 命令失败：%s", result.stderr)
        return None
    return json.loads(result.stdout)


def get_namespaces():
    """获取集群中的所有命名空间。"""
    data = kubectl_json(["get", "namespaces"])
    if not data:
        return []
    return [item["metadata"]["name"] for item in data.get("items", [])]


def get_network_policies(namespace="--all-namespaces"):
    """获取指定命名空间或所有命名空间的网络策略。"""
    if namespace == "--all-namespaces":
        data = kubectl_json(["get", "networkpolicies", "--all-namespaces"])
    else:
        data = kubectl_json(["get", "networkpolicies", "-n", namespace])
    return data.get("items", []) if data else []


def get_pods(namespace="--all-namespaces"):
    """获取指定命名空间或所有命名空间的 Pod。"""
    if namespace == "--all-namespaces":
        data = kubectl_json(["get", "pods", "--all-namespaces"])
    else:
        data = kubectl_json(["get", "pods", "-n", namespace])
    return data.get("items", []) if data else []


def labels_match_selector(pod_labels, selector):
    """检查 Pod Label 是否匹配策略选择器。"""
    if not selector:
        return True  # 空选择器匹配所有 Pod
    match_labels = selector.get("matchLabels", {})
    for key, value in match_labels.items():
        if pod_labels.get(key) != value:
            return False
    return True


def analyze_policy_coverage(policies, pods):
    """分析策略覆盖率，确定哪些 Pod 受策略保护。"""
    coverage = defaultdict(lambda: {"ingress_policies": [], "egress_policies": [], "covered": False})

    for pod in pods:
        pod_name = pod["metadata"]["name"]
        pod_ns = pod["metadata"]["namespace"]
        pod_labels = pod["metadata"].get("labels", {})
        pod_key = f"{pod_ns}/{pod_name}"

        for policy in policies:
            policy_ns = policy["metadata"]["namespace"]
            if policy_ns != pod_ns:
                continue

            spec = policy.get("spec", {})
            pod_selector = spec.get("podSelector", {})
            policy_types = spec.get("policyTypes", [])

            if labels_match_selector(pod_labels, pod_selector):
                if "Ingress" in policy_types:
                    coverage[pod_key]["ingress_policies"].append(policy["metadata"]["name"])
                if "Egress" in policy_types:
                    coverage[pod_key]["egress_policies"].append(policy["metadata"]["name"])
                coverage[pod_key]["covered"] = True

    return dict(coverage)


def detect_overly_permissive_policies(policies):
    """检测允许所有流量的过度宽松策略。"""
    permissive = []
    for policy in policies:
        spec = policy.get("spec", {})
        issues = []

        # 检查入站规则
        ingress_rules = spec.get("ingress", [])
        for rule in ingress_rules:
            froms = rule.get("from", [])
            if not froms:  # 允许所有入站来源
                issues.append("允许所有入站来源（空 from 字段）")

        # 检查出站规则
        egress_rules = spec.get("egress", [])
        for rule in egress_rules:
            tos = rule.get("to", [])
            if not tos:  # 允许所有出站目标
                issues.append("允许所有出站目标（空 to 字段）")

        if issues:
            permissive.append({
                "name": policy["metadata"]["name"],
                "namespace": policy["metadata"]["namespace"],
                "issues": issues,
            })
    return permissive


def analyze_namespace_isolation(policies, namespaces):
    """分析每个命名空间的隔离状态，检查是否存在默认拒绝策略。"""
    isolation = {}
    for ns in namespaces:
        ns_policies = [p for p in policies if p["metadata"]["namespace"] == ns]
        has_default_deny_ingress = False
        has_default_deny_egress = False

        for policy in ns_policies:
            spec = policy.get("spec", {})
            pod_selector = spec.get("podSelector", {})
            policy_types = spec.get("policyTypes", [])

            # 检查是否为默认拒绝策略（空选择器 + 无规则）
            is_catch_all = not pod_selector or pod_selector == {}
            has_no_ingress_rules = "ingress" not in spec or spec["ingress"] == []
            has_no_egress_rules = "egress" not in spec or spec["egress"] == []

            if is_catch_all and "Ingress" in policy_types and has_no_ingress_rules:
                has_default_deny_ingress = True
            if is_catch_all and "Egress" in policy_types and has_no_egress_rules:
                has_default_deny_egress = True

        isolation[ns] = {
            "policy_count": len(ns_policies),
            "has_default_deny_ingress": has_default_deny_ingress,
            "has_default_deny_egress": has_default_deny_egress,
            "isolation_score": (int(has_default_deny_ingress) + int(has_default_deny_egress)) / 2 * 100,
        }
    return isolation


def generate_report(policies, pods, coverage, permissive, isolation, namespace):
    """生成网络策略审计报告。"""
    uncovered_pods = [pod_key for pod_key, data in coverage.items() if not data["covered"]]
    pods_without_egress = [
        pod_key for pod_key, data in coverage.items()
        if data["covered"] and not data["egress_policies"]
    ]

    # 计算隔离良好的命名空间数
    well_isolated_ns = sum(
        1 for ns_data in isolation.values()
        if ns_data["has_default_deny_ingress"] and ns_data["has_default_deny_egress"]
    )

    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "scope": namespace,
        "summary": {
            "total_policies": len(policies),
            "total_pods": len(pods),
            "covered_pods": len(coverage),
            "uncovered_pods": len(uncovered_pods),
            "overly_permissive_policies": len(permissive),
            "well_isolated_namespaces": well_isolated_ns,
        },
        "namespace_isolation": isolation,
        "uncovered_pods": uncovered_pods[:20],
        "pods_without_egress_policy": pods_without_egress[:20],
        "overly_permissive_policies": permissive,
        "recommendations": [],
    }

    # 生成建议
    if uncovered_pods:
        report["recommendations"].append(
            f"发现 {len(uncovered_pods)} 个 Pod 未受任何网络策略保护，存在安全风险"
        )
    if permissive:
        report["recommendations"].append(
            f"发现 {len(permissive)} 个过度宽松的策略，应限制允许范围"
        )
    for ns, data in isolation.items():
        if not data["has_default_deny_ingress"]:
            report["recommendations"].append(f"命名空间 '{ns}' 缺少默认拒绝入站策略")
        if not data["has_default_deny_egress"]:
            report["recommendations"].append(f"命名空间 '{ns}' 缺少默认拒绝出站策略")

    return report


def main():
    parser = argparse.ArgumentParser(description="Kubernetes 网络策略审计 Agent")
    parser.add_argument("--namespace", default="--all-namespaces", help="目标命名空间（默认：所有命名空间）")
    parser.add_argument("--output", default="network_policy_audit.json", help="输出报告文件名")
    args = parser.parse_args()

    logger.info("开始 Kubernetes 网络策略审计，范围：%s", args.namespace)

    namespaces = get_namespaces()
    policies = get_network_policies(args.namespace)
    pods = get_pods(args.namespace)

    logger.info("发现 %d 个命名空间，%d 条策略，%d 个 Pod", len(namespaces), len(policies), len(pods))

    coverage = analyze_policy_coverage(policies, pods)
    permissive = detect_overly_permissive_policies(policies)
    isolation = analyze_namespace_isolation(policies, namespaces)
    report = generate_report(policies, pods, coverage, permissive, isolation, args.namespace)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str, ensure_ascii=False)

    logger.info(
        "审计完成：%d 条策略，%d 个 Pod 未受保护，%d 条过度宽松策略",
        report["summary"]["total_policies"],
        report["summary"]["uncovered_pods"],
        report["summary"]["overly_permissive_policies"],
    )
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))


if __name__ == "__main__":
    main()
