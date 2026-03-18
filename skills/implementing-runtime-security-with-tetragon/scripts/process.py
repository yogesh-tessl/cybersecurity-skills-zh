#!/usr/bin/env python3
"""
Tetragon 运行时安全事件分析器

解析 Tetragon JSON 事件日志，生成安全报告，
包括进程执行异常、策略违规以及容器逃逸尝试检测。
"""

import json
import sys
import subprocess
import argparse
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from pathlib import Path


def run_kubectl_command(command: list[str]) -> str:
    """执行 kubectl 命令并返回输出。"""
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            print(f"[错误] kubectl 命令失败：{result.stderr.strip()}")
            return ""
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        print("[错误] kubectl 命令超时")
        return ""
    except FileNotFoundError:
        print("[错误] PATH 中未找到 kubectl")
        return ""


def get_tetragon_status() -> dict:
    """检查 Tetragon DaemonSet 健康状态。"""
    output = run_kubectl_command([
        "kubectl", "get", "ds", "tetragon", "-n", "kube-system",
        "-o", "jsonpath={.status.desiredNumberScheduled},{.status.numberReady}"
    ])
    if not output:
        return {"healthy": False, "desired": 0, "ready": 0}
    parts = output.split(",")
    desired = int(parts[0]) if len(parts) > 0 and parts[0] else 0
    ready = int(parts[1]) if len(parts) > 1 and parts[1] else 0
    return {"healthy": desired == ready and desired > 0, "desired": desired, "ready": ready}


def get_tracing_policies() -> list[dict]:
    """列出集群中部署的所有 TracingPolicy。"""
    output = run_kubectl_command([
        "kubectl", "get", "tracingpolicies", "-o", "json"
    ])
    if not output:
        return []
    try:
        data = json.loads(output)
        policies = []
        for item in data.get("items", []):
            policies.append({
                "name": item["metadata"]["name"],
                "created": item["metadata"].get("creationTimestamp", "unknown"),
                "kprobes": len(item.get("spec", {}).get("kprobes", [])),
                "tracepoints": len(item.get("spec", {}).get("tracepoints", []))
            })
        return policies
    except (json.JSONDecodeError, KeyError):
        return []


def parse_tetragon_events(log_file: str) -> list[dict]:
    """解析 Tetragon JSON 事件日志文件。"""
    events = []
    path = Path(log_file)
    if not path.exists():
        print(f"[错误] 日志文件不存在：{log_file}")
        return events

    with open(path, "r") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                events.append(event)
            except json.JSONDecodeError:
                print(f"[警告] 跳过第 {line_num} 行的格式错误 JSON")
    return events


def classify_event(event: dict) -> str:
    """按类型对 Tetragon 事件进行分类。"""
    if "process_exec" in event:
        return "process_exec"
    elif "process_exit" in event:
        return "process_exit"
    elif "process_kprobe" in event:
        return "kprobe"
    elif "process_tracepoint" in event:
        return "tracepoint"
    elif "process_lsm" in event:
        return "lsm"
    return "unknown"


def extract_process_info(event: dict) -> dict:
    """从 Tetragon 事件中提取进程信息。"""
    info = {"binary": "", "args": "", "namespace": "", "pod": "", "uid": 0, "action": ""}
    for event_type in ["process_exec", "process_kprobe", "process_tracepoint"]:
        if event_type in event:
            process = event[event_type].get("process", {})
            info["binary"] = process.get("binary", "")
            info["args"] = process.get("arguments", "")
            info["uid"] = process.get("uid", {}).get("value", 0)
            pod_info = process.get("pod", {})
            info["namespace"] = pod_info.get("namespace", "")
            info["pod"] = pod_info.get("name", "")
            if event_type == "process_kprobe":
                info["action"] = event[event_type].get("action", "")
            break
    return info


def detect_suspicious_binaries(events: list[dict]) -> list[dict]:
    """检测已知可疑二进制文件的执行。"""
    suspicious_binaries = {
        "/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/curl",
        "/usr/bin/wget", "/usr/bin/nc", "/usr/bin/ncat",
        "/usr/bin/nmap", "/usr/bin/python", "/usr/bin/python3",
        "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/gcc",
        "/usr/bin/cc", "/usr/bin/make", "/usr/bin/xmrig",
        "/tmp/xmrig", "/usr/bin/minerd",
        "/usr/bin/sudo", "/bin/su", "/usr/bin/passwd",
        "/usr/bin/nsenter", "/usr/bin/unshare"
    }
    findings = []
    for event in events:
        info = extract_process_info(event)
        if info["binary"] in suspicious_binaries:
            findings.append({
                "severity": "HIGH" if info["binary"] in {"/usr/bin/xmrig", "/usr/bin/nsenter", "/usr/bin/unshare"} else "MEDIUM",
                "binary": info["binary"],
                "args": info["args"],
                "namespace": info["namespace"],
                "pod": info["pod"],
                "description": f"检测到可疑二进制执行：{info['binary']}"
            })
    return findings


def detect_privilege_escalation(events: list[dict]) -> list[dict]:
    """从事件数据中检测权限提升尝试。"""
    findings = []
    priv_esc_binaries = {"/usr/bin/sudo", "/bin/su", "/usr/bin/passwd", "/usr/bin/newgrp"}
    for event in events:
        info = extract_process_info(event)
        if info["binary"] in priv_esc_binaries and info["namespace"]:
            findings.append({
                "severity": "CRITICAL",
                "binary": info["binary"],
                "namespace": info["namespace"],
                "pod": info["pod"],
                "description": f"检测到通过 {info['binary']} 进行权限提升的尝试，位于 Pod {info['pod']}"
            })
        if info["uid"] == 0 and info["binary"] and info["namespace"]:
            findings.append({
                "severity": "HIGH",
                "binary": info["binary"],
                "namespace": info["namespace"],
                "pod": info["pod"],
                "description": f"进程以 root 身份运行（UID 0）：{info['binary']}"
            })
    return findings


def detect_container_escape_attempts(events: list[dict]) -> list[dict]:
    """检测潜在的容器逃逸尝试。"""
    escape_indicators = {
        "__x64_sys_setns": "命名空间操纵（潜在容器逃逸）",
        "__x64_sys_unshare": "命名空间 unshare（潜在权限提升）",
        "__x64_sys_mount": "Mount 系统调用（潜在宿主文件系统访问）",
        "__x64_sys_ptrace": "Ptrace 系统调用（潜在进程注入）",
    }
    findings = []
    for event in events:
        if "process_kprobe" in event:
            function_name = event["process_kprobe"].get("functionName", "")
            if function_name in escape_indicators:
                info = extract_process_info(event)
                findings.append({
                    "severity": "CRITICAL",
                    "function": function_name,
                    "binary": info["binary"],
                    "namespace": info["namespace"],
                    "pod": info["pod"],
                    "action": info["action"],
                    "description": escape_indicators[function_name]
                })
    return findings


def generate_event_summary(events: list[dict]) -> dict:
    """生成 Tetragon 事件的统计摘要。"""
    event_types = Counter()
    namespaces = Counter()
    binaries = Counter()
    actions = Counter()

    for event in events:
        event_type = classify_event(event)
        event_types[event_type] += 1
        info = extract_process_info(event)
        if info["namespace"]:
            namespaces[info["namespace"]] += 1
        if info["binary"]:
            binaries[info["binary"]] += 1
        if info["action"]:
            actions[info["action"]] += 1

    return {
        "total_events": len(events),
        "event_types": dict(event_types.most_common(10)),
        "top_namespaces": dict(namespaces.most_common(10)),
        "top_binaries": dict(binaries.most_common(20)),
        "enforcement_actions": dict(actions),
    }


def generate_report(events: list[dict], output_format: str = "text") -> str:
    """生成全面的安全报告。"""
    summary = generate_event_summary(events)
    suspicious = detect_suspicious_binaries(events)
    priv_esc = detect_privilege_escalation(events)
    escape_attempts = detect_container_escape_attempts(events)
    tetragon_status = get_tetragon_status()
    policies = get_tracing_policies()

    if output_format == "json":
        report = {
            "report_generated": datetime.utcnow().isoformat(),
            "tetragon_status": tetragon_status,
            "tracing_policies": policies,
            "event_summary": summary,
            "findings": {
                "suspicious_binaries": suspicious,
                "privilege_escalation": priv_esc,
                "container_escape_attempts": escape_attempts
            },
            "risk_score": calculate_risk_score(suspicious, priv_esc, escape_attempts)
        }
        return json.dumps(report, indent=2)

    lines = []
    lines.append("=" * 70)
    lines.append("TETRAGON 运行时安全报告")
    lines.append(f"生成时间：{datetime.utcnow().isoformat()}")
    lines.append("=" * 70)

    lines.append("\n## Tetragon 健康状态")
    lines.append(f"  状态：{'健康' if tetragon_status['healthy'] else '异常'}")
    lines.append(f"  节点：{tetragon_status['ready']}/{tetragon_status['desired']} 就绪")

    lines.append(f"\n## 已部署 TracingPolicy：{len(policies)}")
    for p in policies:
        lines.append(f"  - {p['name']}（kprobes：{p['kprobes']}，tracepoints：{p['tracepoints']}）")

    lines.append(f"\n## 事件摘要")
    lines.append(f"  事件总数：{summary['total_events']}")
    lines.append("  事件类型：")
    for etype, count in summary["event_types"].items():
        lines.append(f"    {etype}：{count}")

    lines.append("\n  高频命名空间：")
    for ns, count in summary["top_namespaces"].items():
        lines.append(f"    {ns}：{count}")

    lines.append("\n  高频二进制：")
    for binary, count in list(summary["top_binaries"].items())[:10]:
        lines.append(f"    {binary}：{count}")

    risk = calculate_risk_score(suspicious, priv_esc, escape_attempts)
    lines.append(f"\n## 风险评分：{risk['score']}/100（{risk['level']}）")

    if escape_attempts:
        lines.append(f"\n## 严重：容器逃逸尝试（{len(escape_attempts)} 起）")
        for f in escape_attempts:
            lines.append(f"  [{f['severity']}] {f['description']}")
            lines.append(f"    Pod：{f['namespace']}/{f['pod']} | 二进制：{f['binary']}")

    if priv_esc:
        lines.append(f"\n## 权限提升发现（{len(priv_esc)} 项）")
        for f in priv_esc[:20]:
            lines.append(f"  [{f['severity']}] {f['description']}")

    if suspicious:
        lines.append(f"\n## 可疑二进制执行（{len(suspicious)} 项）")
        for f in suspicious[:20]:
            lines.append(f"  [{f['severity']}] {f['description']}")
            lines.append(f"    命名空间：{f['namespace']} | Pod：{f['pod']}")

    lines.append("\n" + "=" * 70)
    return "\n".join(lines)


def calculate_risk_score(suspicious: list, priv_esc: list, escapes: list) -> dict:
    """根据发现结果计算总体风险评分。"""
    score = 0
    score += len(escapes) * 25
    score += len([f for f in priv_esc if f["severity"] == "CRITICAL"]) * 15
    score += len([f for f in priv_esc if f["severity"] == "HIGH"]) * 5
    score += len([f for f in suspicious if f["severity"] == "HIGH"]) * 10
    score += len([f for f in suspicious if f["severity"] == "MEDIUM"]) * 3
    score = min(score, 100)

    if score >= 80:
        level = "严重"
    elif score >= 50:
        level = "高危"
    elif score >= 25:
        level = "中危"
    else:
        level = "低危"

    return {"score": score, "level": level}


def main():
    parser = argparse.ArgumentParser(
        description="Tetragon 运行时安全事件分析器"
    )
    parser.add_argument(
        "--log-file",
        help="Tetragon JSON 事件日志文件路径"
    )
    parser.add_argument(
        "--format", choices=["text", "json"], default="text",
        help="输出格式（默认：text）"
    )
    parser.add_argument(
        "--status-only", action="store_true",
        help="仅检查 Tetragon 健康状态和策略状态"
    )
    args = parser.parse_args()

    if args.status_only:
        status = get_tetragon_status()
        policies = get_tracing_policies()
        print(f"Tetragon 健康状态：{'健康' if status['healthy'] else '异常'}")
        print(f"就绪节点：{status['ready']}/{status['desired']}")
        print(f"TracingPolicy：{len(policies)}")
        for p in policies:
            print(f"  - {p['name']}")
        return

    if not args.log_file:
        print("[错误] 需要提供 --log-file（或使用 --status-only）")
        sys.exit(1)

    events = parse_tetragon_events(args.log_file)
    if not events:
        print("[警告] 日志文件中未发现事件")
        return

    report = generate_report(events, args.format)
    print(report)


if __name__ == "__main__":
    main()
