#!/usr/bin/env python3
"""
Falco 容器逃逸规则管理器 - 生成、验证并部署
用于容器逃逸检测的自定义 Falco 规则。
"""

import json
import subprocess
import sys
import argparse
from pathlib import Path
from datetime import datetime

# 容器逃逸检测规则模板
ESCAPE_RULES = {
    "mount_host_fs": {
        "rule": "Container Mounting Host Filesystem",
        "desc": "Detect a container attempting to mount the host filesystem",
        "condition": 'spawned_process and container and proc.name = mount and (proc.args contains "/host" or proc.args contains "nsenter")',
        "priority": "CRITICAL",
        "tags": ["container", "escape", "T1611"],
    },
    "nsenter_usage": {
        "rule": "Nsenter Execution in Container",
        "desc": "Detect nsenter being used to escape container namespaces",
        "condition": "spawned_process and container and proc.name = nsenter",
        "priority": "CRITICAL",
        "tags": ["container", "escape", "namespace", "T1611"],
    },
    "privileged_container": {
        "rule": "Launch Privileged Container",
        "desc": "Detect a privileged container being launched",
        "condition": "container_started and container and container.privileged=true",
        "priority": "WARNING",
        "tags": ["container", "privileged", "T1610"],
    },
    "cgroup_escape": {
        "rule": "Write to Cgroup Release Agent",
        "desc": "Detect writes to cgroup release_agent - known escape vector",
        "condition": "open_write and container and fd.name endswith release_agent",
        "priority": "CRITICAL",
        "tags": ["container", "escape", "cgroup", "CVE-2022-0492"],
    },
    "docker_socket": {
        "rule": "Container Accessing Docker Socket",
        "desc": "Detect container accessing Docker socket for host control",
        "condition": "(open_read or open_write) and container and fd.name = /var/run/docker.sock",
        "priority": "CRITICAL",
        "tags": ["container", "escape", "docker-socket", "T1610"],
    },
    "kernel_module": {
        "rule": "Container Loading Kernel Module",
        "desc": "Detect a container attempting to load a kernel module",
        "condition": "spawned_process and container and proc.name in (insmod, modprobe)",
        "priority": "CRITICAL",
        "tags": ["container", "escape", "kernel", "T1611"],
    },
    "shadow_file": {
        "rule": "Container Reading Host Shadow File",
        "desc": "Detect container reading /etc/shadow",
        "condition": 'open_read and container and (fd.name = /etc/shadow or fd.name startswith /host/etc/shadow)',
        "priority": "CRITICAL",
        "tags": ["container", "credential-access", "T1003"],
    },
    "sysrq_trigger": {
        "rule": "Write to Sysrq Trigger from Container",
        "desc": "Detect writes to /proc/sysrq-trigger from container",
        "condition": "open_write and container and fd.name = /proc/sysrq-trigger",
        "priority": "CRITICAL",
        "tags": ["container", "escape", "host-manipulation"],
    },
}


def generate_rule_yaml(rule_key: str, rule_data: dict) -> str:
    """以 YAML 格式生成单条 Falco 规则。"""
    tags_str = ", ".join(rule_data["tags"])
    output_fields = (
        "user=%user.name container_id=%container.id "
        "container_name=%container.name image=%container.image.repository "
        "command=%proc.cmdline"
    )
    return f"""- rule: {rule_data['rule']}
  desc: {rule_data['desc']}
  condition: >
    {rule_data['condition']}
  output: >
    {rule_data['desc']}
    ({output_fields})
  priority: {rule_data['priority']}
  tags: [{tags_str}]
"""


def generate_all_rules() -> str:
    """生成用于容器逃逸检测的完整 Falco 规则文件。"""
    header = f"""# Container Escape Detection Rules for Falco
# Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
# Deploy to: /etc/falco/rules.d/container-escape.yaml

- list: escape_binaries
  items: [nsenter, chroot, unshare, mount, umount, pivot_root]

- macro: container_escape_binary
  condition: spawned_process and container and proc.name in (escape_binaries)

"""
    rules = ""
    for key, data in ESCAPE_RULES.items():
        rules += generate_rule_yaml(key, data) + "\n"

    return header + rules


def parse_falco_alerts(log_file: str) -> list:
    """从日志文件解析 Falco JSON 告警。"""
    alerts = []
    path = Path(log_file)
    if not path.exists():
        print(f"日志文件未找到：{log_file}", file=sys.stderr)
        return alerts

    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            alert = json.loads(line)
            alerts.append({
                "time": alert.get("time", ""),
                "rule": alert.get("rule", ""),
                "priority": alert.get("priority", ""),
                "output": alert.get("output", ""),
                "tags": alert.get("tags", []),
                "container_name": alert.get("output_fields", {}).get("container.name", ""),
                "container_image": alert.get("output_fields", {}).get("container.image.repository", ""),
            })
        except json.JSONDecodeError:
            continue

    return alerts


def summarize_alerts(alerts: list) -> dict:
    """按规则和严重级别汇总 Falco 告警。"""
    summary = {"total": len(alerts), "by_priority": {}, "by_rule": {}, "escape_attempts": []}

    for alert in alerts:
        pri = alert["priority"]
        rule = alert["rule"]
        summary["by_priority"][pri] = summary["by_priority"].get(pri, 0) + 1
        summary["by_rule"][rule] = summary["by_rule"].get(rule, 0) + 1

        if any(tag in alert.get("tags", []) for tag in ["escape", "T1611", "T1610"]):
            summary["escape_attempts"].append(alert)

    return summary


def check_falco_health() -> dict:
    """检查 Falco 是否正在运行且健康。"""
    result = subprocess.run(
        ["kubectl", "get", "pods", "-n", "falco", "-l", "app.kubernetes.io/name=falco",
         "-o", "json"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return {"healthy": False, "error": result.stderr}

    pods = json.loads(result.stdout)
    pod_status = []
    for pod in pods.get("items", []):
        name = pod["metadata"]["name"]
        phase = pod["status"]["phase"]
        node = pod["spec"].get("nodeName", "unknown")
        pod_status.append({"name": name, "phase": phase, "node": node})

    all_running = all(p["phase"] == "Running" for p in pod_status)
    return {"healthy": all_running, "pods": pod_status}


def main():
    parser = argparse.ArgumentParser(description="Falco 容器逃逸规则管理器")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("generate", help="生成容器逃逸检测规则")

    parse_cmd = subparsers.add_parser("parse-alerts", help="解析 Falco 告警日志")
    parse_cmd.add_argument("--log-file", required=True, help="Falco JSON 日志文件路径")

    subparsers.add_parser("health", help="检查 Falco 部署健康状态")

    deploy_cmd = subparsers.add_parser("deploy", help="将规则部署到 Kubernetes")
    deploy_cmd.add_argument("--namespace", default="falco", help="Falco 命名空间")

    args = parser.parse_args()

    if args.command == "generate":
        print(generate_all_rules())

    elif args.command == "parse-alerts":
        alerts = parse_falco_alerts(args.log_file)
        summary = summarize_alerts(alerts)
        print(json.dumps(summary, indent=2))

    elif args.command == "health":
        health = check_falco_health()
        print(json.dumps(health, indent=2))

    elif args.command == "deploy":
        rules_yaml = generate_all_rules()
        proc = subprocess.run(
            ["kubectl", "create", "configmap", "falco-escape-rules",
             "-n", args.namespace, "--from-literal=container-escape.yaml=" + rules_yaml,
             "--dry-run=client", "-o", "yaml"],
            capture_output=True, text=True,
        )
        apply = subprocess.run(
            ["kubectl", "apply", "-f", "-"],
            input=proc.stdout, capture_output=True, text=True,
        )
        print(apply.stdout)
        if apply.returncode == 0:
            print("规则已部署。重启 Falco 以加载：")
            print(f"  kubectl rollout restart daemonset/falco -n {args.namespace}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
