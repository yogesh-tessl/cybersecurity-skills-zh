#!/usr/bin/env python3
"""检测 Kubernetes 中容器逃逸向量的 Agent。"""

import json
import argparse
from datetime import datetime

from kubernetes import client, config


DANGEROUS_CAPS = [
    "SYS_ADMIN", "SYS_PTRACE", "SYS_RAWIO", "SYS_MODULE",
    "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW",
]

DANGEROUS_HOST_PATHS = ["/", "/etc", "/root", "/var/run/docker.sock",
                        "/var/run/crio", "/proc", "/sys"]


def load_kube_config():
    """加载 Kubernetes 配置。"""
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()


def check_privileged_containers(v1):
    """查找运行特权容器的 Pod。"""
    findings = []
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        for container in pod.spec.containers or []:
            sc = container.security_context
            if sc and sc.privileged:
                findings.append({
                    "namespace": pod.metadata.namespace,
                    "pod": pod.metadata.name,
                    "container": container.name,
                    "issue": "privileged container",
                    "severity": "CRITICAL",
                })
    return findings


def check_dangerous_capabilities(v1):
    """查找具有危险 Linux 能力的容器。"""
    findings = []
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        for container in pod.spec.containers or []:
            sc = container.security_context
            if not sc or not sc.capabilities or not sc.capabilities.add:
                continue
            for cap in sc.capabilities.add:
                if cap in DANGEROUS_CAPS:
                    findings.append({
                        "namespace": pod.metadata.namespace,
                        "pod": pod.metadata.name,
                        "container": container.name,
                        "capability": cap,
                        "severity": "HIGH",
                    })
    return findings


def check_host_namespaces(v1):
    """查找共享宿主机 PID、网络或 IPC 命名空间的 Pod。"""
    findings = []
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        spec = pod.spec
        ns_issues = []
        if spec.host_pid:
            ns_issues.append("hostPID")
        if spec.host_network:
            ns_issues.append("hostNetwork")
        if spec.host_ipc:
            ns_issues.append("hostIPC")
        if ns_issues:
            findings.append({
                "namespace": pod.metadata.namespace,
                "pod": pod.metadata.name,
                "host_namespaces": ns_issues,
                "severity": "HIGH",
            })
    return findings


def check_dangerous_mounts(v1):
    """查找具有危险 hostPath 卷挂载的 Pod。"""
    findings = []
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        for vol in pod.spec.volumes or []:
            if not vol.host_path:
                continue
            path = vol.host_path.path
            if any(path == dp or path.startswith(dp + "/") for dp in DANGEROUS_HOST_PATHS):
                findings.append({
                    "namespace": pod.metadata.namespace,
                    "pod": pod.metadata.name,
                    "volume": vol.name,
                    "host_path": path,
                    "severity": "CRITICAL" if path in ("/", "/var/run/docker.sock") else "HIGH",
                })
    return findings


def check_docker_socket(v1):
    """专门检测 Docker/CRI socket 挂载。"""
    findings = []
    sockets = ["/var/run/docker.sock", "/var/run/crio/crio.sock",
               "/run/containerd/containerd.sock"]
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        for vol in pod.spec.volumes or []:
            if vol.host_path and vol.host_path.path in sockets:
                findings.append({
                    "namespace": pod.metadata.namespace,
                    "pod": pod.metadata.name,
                    "socket_path": vol.host_path.path,
                    "severity": "CRITICAL",
                })
    return findings


def check_root_containers(v1):
    """查找以 root 运行的容器。"""
    findings = []
    pods = v1.list_pod_for_all_namespaces()
    for pod in pods.items:
        for container in pod.spec.containers or []:
            sc = container.security_context
            if sc and sc.run_as_user == 0:
                findings.append({
                    "namespace": pod.metadata.namespace,
                    "pod": pod.metadata.name,
                    "container": container.name,
                    "issue": "running as UID 0",
                    "severity": "MEDIUM",
                })
            elif not sc or sc.run_as_non_root is not True:
                findings.append({
                    "namespace": pod.metadata.namespace,
                    "pod": pod.metadata.name,
                    "container": container.name,
                    "issue": "runAsNonRoot not enforced",
                    "severity": "LOW",
                })
    return findings


def main():
    parser = argparse.ArgumentParser(description="容器逃逸检测 Agent")
    parser.add_argument("--output", default="container_escape_report.json")
    parser.add_argument("--action", choices=[
        "privileged", "capabilities", "namespaces", "mounts", "socket", "full_scan"
    ], default="full_scan")
    args = parser.parse_args()

    load_kube_config()
    v1 = client.CoreV1Api()
    report = {"generated_at": datetime.utcnow().isoformat(), "findings": {}}

    if args.action in ("privileged", "full_scan"):
        findings = check_privileged_containers(v1)
        report["findings"]["privileged"] = findings
        print(f"[+] 特权容器：{len(findings)}")

    if args.action in ("capabilities", "full_scan"):
        findings = check_dangerous_capabilities(v1)
        report["findings"]["dangerous_caps"] = findings
        print(f"[+] 危险能力：{len(findings)}")

    if args.action in ("namespaces", "full_scan"):
        findings = check_host_namespaces(v1)
        report["findings"]["host_namespaces"] = findings
        print(f"[+] 宿主机命名空间共享：{len(findings)}")

    if args.action in ("mounts", "full_scan"):
        findings = check_dangerous_mounts(v1)
        report["findings"]["dangerous_mounts"] = findings
        print(f"[+] 危险挂载：{len(findings)}")

    if args.action in ("socket", "full_scan"):
        findings = check_docker_socket(v1)
        report["findings"]["socket_mounts"] = findings
        print(f"[+] 容器运行时 socket 挂载：{len(findings)}")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
