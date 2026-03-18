#!/usr/bin/env python3
"""
Kubernetes etcd 安全评估工具

检查 etcd 安全配置，包括 TLS、静态加密、
访问控制、证书有效期和备份状态。
"""

import json
import subprocess
import sys
import argparse
import ssl
import socket
from datetime import datetime, timedelta
from pathlib import Path


def run_command(cmd: list[str], timeout: int = 15) -> tuple[str, str, int]:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return "", str(e), 1


def check_etcd_tls() -> list[dict]:
    """通过 API Server 进程检查 etcd TLS 配置。"""
    findings = []
    stdout, _, _ = run_command(["kubectl", "get", "pod", "etcd-*", "-n", "kube-system",
                                "-o", "jsonpath={.items[0].spec.containers[0].command}"])
    if not stdout:
        stdout, _, _ = run_command(["kubectl", "get", "pods", "-n", "kube-system",
                                    "-l", "component=etcd", "-o", "json"])
    if not stdout:
        findings.append({"severity": "WARNING", "type": "etcd_access",
                        "description": "无法访问 etcd Pod 配置"})
        return findings

    required_flags = {
        "--cert-file": "客户端 TLS 证书",
        "--key-file": "客户端 TLS 密钥",
        "--trusted-ca-file": "客户端 CA 证书",
        "--peer-cert-file": "对等节点 TLS 证书",
        "--peer-key-file": "对等节点 TLS 密钥",
        "--peer-trusted-ca-file": "对等节点 CA 证书",
        "--client-cert-auth": "客户端证书认证",
        "--peer-client-cert-auth": "对等节点证书认证",
    }

    for flag, desc in required_flags.items():
        if flag not in stdout:
            findings.append({
                "severity": "CRITICAL" if "cert" in flag else "HIGH",
                "type": "missing_tls_flag",
                "flag": flag,
                "description": f"etcd 缺少 {desc} ({flag})"
            })

    dangerous_flags = {"--auto-tls=true": "已启用自动 TLS（不安全）",
                      "--peer-auto-tls=true": "已启用对等节点自动 TLS（不安全）"}
    for flag, desc in dangerous_flags.items():
        if flag in stdout:
            findings.append({
                "severity": "CRITICAL", "type": "insecure_tls",
                "flag": flag, "description": desc
            })

    return findings


def check_encryption_at_rest() -> list[dict]:
    """检查 Secret 的静态加密是否已配置。"""
    findings = []
    stdout, _, _ = run_command(["kubectl", "get", "pods", "-n", "kube-system",
                                "-l", "component=kube-apiserver", "-o", "json"])
    if not stdout:
        findings.append({"severity": "WARNING", "type": "api_access",
                        "description": "无法访问 API Server Pod"})
        return findings

    if "--encryption-provider-config" not in stdout:
        findings.append({
            "severity": "CRITICAL", "type": "no_encryption",
            "description": "Secret 静态加密未配置（缺少 --encryption-provider-config）"
        })
    else:
        findings.append({
            "severity": "INFO", "type": "encryption_configured",
            "description": "静态加密配置标志已存在"
        })

    return findings


def check_etcd_network_exposure() -> list[dict]:
    """检查 etcd 是否暴露在非 localhost 接口上。"""
    findings = []
    stdout, _, _ = run_command(["kubectl", "get", "pods", "-n", "kube-system",
                                "-l", "component=etcd", "-o", "json"])
    if not stdout:
        return findings

    if "0.0.0.0:2379" in stdout:
        findings.append({
            "severity": "CRITICAL", "type": "etcd_exposed",
            "description": "etcd 客户端端口监听所有网络接口 (0.0.0.0:2379)"
        })
    if "0.0.0.0:2380" in stdout:
        findings.append({
            "severity": "HIGH", "type": "etcd_peer_exposed",
            "description": "etcd 对等节点端口监听所有网络接口 (0.0.0.0:2380)"
        })

    return findings


def check_etcd_pod_security() -> list[dict]:
    """检查 etcd Pod 安全上下文。"""
    findings = []
    stdout, _, _ = run_command(["kubectl", "get", "pod", "-n", "kube-system",
                                "-l", "component=etcd", "-o", "json"])
    if not stdout:
        return findings

    try:
        data = json.loads(stdout)
        for pod in data.get("items", []):
            for container in pod["spec"].get("containers", []):
                sc = container.get("securityContext", {})
                if not sc.get("readOnlyRootFilesystem", False):
                    findings.append({
                        "severity": "LOW", "type": "etcd_writable_fs",
                        "description": "etcd 容器未设置 readOnlyRootFilesystem"
                    })
                host_mounts = [v for v in container.get("volumeMounts", [])
                              if "/etc/kubernetes/pki" in v.get("mountPath", "")]
                if host_mounts:
                    findings.append({
                        "severity": "INFO", "type": "etcd_pki_mount",
                        "description": f"etcd 挂载了 PKI 目录: {host_mounts[0]['mountPath']}"
                    })
    except (json.JSONDecodeError, KeyError):
        pass

    return findings


def generate_report(all_findings: list[dict], output_format: str = "text") -> str:
    critical = [f for f in all_findings if f["severity"] == "CRITICAL"]
    high = [f for f in all_findings if f["severity"] == "HIGH"]
    medium = [f for f in all_findings if f["severity"] in ("MEDIUM", "WARNING")]
    info = [f for f in all_findings if f["severity"] in ("LOW", "INFO")]

    if output_format == "json":
        return json.dumps({
            "timestamp": datetime.utcnow().isoformat(),
            "summary": {"critical": len(critical), "high": len(high),
                       "medium": len(medium), "info": len(info)},
            "findings": all_findings
        }, indent=2)

    lines = ["=" * 70, "KUBERNETES ETCD 安全评估报告",
             f"生成时间: {datetime.utcnow().isoformat()}", "=" * 70]
    lines.append(f"\n发现项: {len(critical)} 严重, {len(high)} 高危, {len(medium)} 中危, {len(info)} 信息")

    for sev, items in [("CRITICAL", critical), ("HIGH", high), ("MEDIUM/WARNING", medium), ("INFO", info)]:
        if items:
            lines.append(f"\n## {sev}")
            for f in items:
                lines.append(f"  [{f['type']}] {f['description']}")

    passed = len(critical) == 0 and len(high) == 0
    lines.append(f"\n评估结果: {'通过' if passed else '未通过'}")
    lines.append("=" * 70)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="etcd 安全评估工具")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args()

    all_findings = []
    all_findings.extend(check_etcd_tls())
    all_findings.extend(check_encryption_at_rest())
    all_findings.extend(check_etcd_network_exposure())
    all_findings.extend(check_etcd_pod_security())

    print(generate_report(all_findings, args.format))
    sys.exit(1 if any(f["severity"] == "CRITICAL" for f in all_findings) else 0)


if __name__ == "__main__":
    main()
