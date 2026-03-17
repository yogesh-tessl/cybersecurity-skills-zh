#!/usr/bin/env python3
"""使用 Calico 实施容器网络策略的代理。

审计 Kubernetes 网络策略，识别未受保护的命名空间，
验证 Calico 策略执行情况，并生成默认拒绝基线策略清单。
"""

import argparse
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path

try:
    from kubernetes import client, config
except ImportError:
    client = None
    config = None


DEFAULT_DENY_INGRESS = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "default-deny-ingress"},
    "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
}

DEFAULT_DENY_EGRESS = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "default-deny-egress"},
    "spec": {"podSelector": {}, "policyTypes": ["Egress"]},
}


class CalicoNetworkPolicyAgent:
    """审计和管理 Kubernetes 上的 Calico 网络策略。"""

    def __init__(self, kubeconfig=None, output_dir="./calico_policy_audit"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []
        self.v1 = None
        self.net_v1 = None
        if client and config:
            try:
                if kubeconfig:
                    config.load_kube_config(config_file=kubeconfig)
                else:
                    config.load_kube_config()
                self.v1 = client.CoreV1Api()
                self.net_v1 = client.NetworkingV1Api()
            except Exception:
                pass

    def _run_calicoctl(self, args):
        """运行 calicoctl 命令并返回解析后的输出。"""
        try:
            result = subprocess.run(
                ["calicoctl"] + args, capture_output=True, text=True, timeout=30
            )
            return result.stdout, result.returncode
        except FileNotFoundError:
            return "", 1
        except subprocess.TimeoutExpired:
            return "", 1

    def list_k8s_network_policies(self):
        """列出所有命名空间的 Kubernetes NetworkPolicy 资源。"""
        if not self.net_v1:
            return []
        policies = self.net_v1.list_network_policy_for_all_namespaces()
        return [{"name": p.metadata.name, "namespace": p.metadata.namespace,
                 "pod_selector": p.spec.pod_selector.match_labels or {},
                 "policy_types": p.spec.policy_types or [],
                 "ingress_rules": len(p.spec.ingress or []),
                 "egress_rules": len(p.spec.egress or [])}
                for p in policies.items]

    def list_calico_policies(self):
        """列出 Calico 专属的 NetworkPolicy 和 GlobalNetworkPolicy 资源。"""
        policies = []
        stdout, rc = self._run_calicoctl(["get", "networkpolicy", "-o", "json", "--all-namespaces"])
        if rc == 0 and stdout.strip():
            try:
                data = json.loads(stdout)
                items = data.get("items", [data]) if "items" in data else [data]
                for item in items:
                    meta = item.get("metadata", {})
                    policies.append({"kind": "NetworkPolicy", "name": meta.get("name"),
                                     "namespace": meta.get("namespace")})
            except json.JSONDecodeError:
                pass

        stdout, rc = self._run_calicoctl(["get", "globalnetworkpolicy", "-o", "json"])
        if rc == 0 and stdout.strip():
            try:
                data = json.loads(stdout)
                items = data.get("items", [data]) if "items" in data else [data]
                for item in items:
                    policies.append({"kind": "GlobalNetworkPolicy",
                                     "name": item.get("metadata", {}).get("name")})
            except json.JSONDecodeError:
                pass
        return policies

    def find_unprotected_namespaces(self):
        """识别没有任何网络策略的命名空间。"""
        if not self.v1 or not self.net_v1:
            return []
        namespaces = [ns.metadata.name for ns in self.v1.list_namespace().items]
        policies = self.net_v1.list_network_policy_for_all_namespaces()
        protected = {p.metadata.namespace for p in policies.items}
        system_ns = {"kube-system", "kube-public", "kube-node-lease", "calico-system"}
        unprotected = [ns for ns in namespaces if ns not in protected and ns not in system_ns]
        for ns in unprotected:
            self.findings.append({"severity": "high", "type": "Unprotected Namespace",
                                  "detail": f"命名空间 '{ns}' 没有网络策略"})
        return unprotected

    def generate_default_deny(self, namespace):
        """为命名空间生成默认拒绝策略清单。"""
        ingress = {**DEFAULT_DENY_INGRESS, "metadata": {**DEFAULT_DENY_INGRESS["metadata"],
                                                         "namespace": namespace}}
        egress = {**DEFAULT_DENY_EGRESS, "metadata": {**DEFAULT_DENY_EGRESS["metadata"],
                                                       "namespace": namespace}}
        return {"namespace": namespace, "ingress_policy": ingress, "egress_policy": egress}

    def check_calico_node_status(self):
        """使用 calicoctl 检查 Calico 节点状态。"""
        stdout, rc = self._run_calicoctl(["node", "status"])
        if rc == 0:
            return {"status": "healthy", "output": stdout[:500]}
        return {"status": "unavailable"}

    def test_connectivity(self, src_pod, dst_pod, namespace, port=80):
        """使用 kubectl exec 测试 Pod 间连通性。"""
        try:
            result = subprocess.run(
                ["kubectl", "exec", src_pod, "-n", namespace, "--",
                 "wget", "--spider", "--timeout=3", f"http://{dst_pod}:{port}"],
                capture_output=True, text=True, timeout=10,
            )
            return {"src": src_pod, "dst": dst_pod, "port": port,
                    "connected": result.returncode == 0}
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {"src": src_pod, "dst": dst_pod, "connected": None, "error": "测试失败"}

    def generate_report(self):
        k8s_policies = self.list_k8s_network_policies()
        calico_policies = self.list_calico_policies()
        unprotected = self.find_unprotected_namespaces()
        node_status = self.check_calico_node_status()
        deny_manifests = [self.generate_default_deny(ns) for ns in unprotected[:5]]

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "k8s_network_policies": {"count": len(k8s_policies), "policies": k8s_policies},
            "calico_policies": {"count": len(calico_policies), "policies": calico_policies},
            "unprotected_namespaces": unprotected,
            "calico_node_status": node_status,
            "recommended_deny_policies": deny_manifests,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "calico_policy_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    parser = argparse.ArgumentParser(
        description="审计和管理 Kubernetes 上的 Calico 网络策略"
    )
    parser.add_argument("--kubeconfig", default=None,
                        help="kubeconfig 文件路径")
    parser.add_argument("--output-dir", default="./calico_policy_audit",
                        help="报告输出目录")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    agent = CalicoNetworkPolicyAgent(kubeconfig=args.kubeconfig,
                                     output_dir=args.output_dir)
    agent.generate_report()


if __name__ == "__main__":
    main()
