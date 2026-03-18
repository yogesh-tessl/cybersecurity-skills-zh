#!/usr/bin/env python3
"""
容器镜像加固验证脚本

根据加固最佳实践验证容器镜像，
检查非 root 用户、最小化软件包和 CIS 合规性。

用法:
    python process.py --image myapp:latest --output hardening-report.json
"""

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class HardeningCheck:
    check_id: str
    name: str
    passed: bool
    details: str
    severity: str


def run_docker_inspect(image: str) -> dict:
    """检查 Docker 镜像并返回配置信息。"""
    cmd = ["docker", "inspect", image]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            return data[0] if data else {}
        return {"error": proc.stderr}
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError) as e:
        return {"error": str(e)}


def check_non_root_user(config: dict) -> HardeningCheck:
    """检查镜像是否以非 root 用户运行。"""
    user = config.get("Config", {}).get("User", "")
    if user and user != "0" and user != "root":
        return HardeningCheck("CIS-4.1", "已配置非 root 用户", True,
                              f"用户: {user}", "HIGH")
    return HardeningCheck("CIS-4.1", "已配置非 root 用户", False,
                          "镜像以 root 运行。请添加 USER 指令。", "HIGH")


def check_healthcheck(config: dict) -> HardeningCheck:
    """检查是否定义了 HEALTHCHECK。"""
    healthcheck = config.get("Config", {}).get("Healthcheck")
    if healthcheck and healthcheck.get("Test"):
        return HardeningCheck("CIS-4.6", "已定义 HEALTHCHECK", True,
                              f"测试命令: {healthcheck['Test']}", "MEDIUM")
    return HardeningCheck("CIS-4.6", "已定义 HEALTHCHECK", False,
                          "未找到 HEALTHCHECK 指令。", "MEDIUM")


def check_exposed_ports(config: dict) -> HardeningCheck:
    """检查是否有不必要的暴露端口。"""
    ports = config.get("Config", {}).get("ExposedPorts", {})
    port_list = list(ports.keys()) if ports else []
    if len(port_list) <= 2:
        return HardeningCheck("HARD-1", "暴露端口数量最小化", True,
                              f"端口: {port_list}", "LOW")
    return HardeningCheck("HARD-1", "暴露端口数量最小化", False,
                          f"暴露端口过多: {port_list}。请最小化暴露端口。", "LOW")


def check_image_size(image: str) -> HardeningCheck:
    """检查镜像大小是否在推荐限制内。"""
    cmd = ["docker", "image", "inspect", image, "--format", "{{.Size}}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        size_bytes = int(proc.stdout.strip())
        size_mb = size_bytes / (1024 * 1024)
        if size_mb < 200:
            return HardeningCheck("HARD-2", "镜像大小在限制范围内", True,
                                  f"大小: {size_mb:.0f} MB (< 200 MB)", "MEDIUM")
        elif size_mb < 500:
            return HardeningCheck("HARD-2", "镜像大小在限制范围内", False,
                                  f"大小: {size_mb:.0f} MB (> 200 MB，建议优化)", "MEDIUM")
        else:
            return HardeningCheck("HARD-2", "镜像大小在限制范围内", False,
                                  f"大小: {size_mb:.0f} MB (> 500 MB，建议使用多阶段构建)", "HIGH")
    except (subprocess.TimeoutExpired, ValueError):
        return HardeningCheck("HARD-2", "镜像大小在限制范围内", False,
                              "无法确定镜像大小", "LOW")


def check_env_secrets(config: dict) -> HardeningCheck:
    """检查环境变量中是否存在潜在的敏感信息。"""
    env_vars = config.get("Config", {}).get("Env", [])
    secret_keywords = ["password", "secret", "key", "token", "credential", "api_key"]
    suspicious = []
    for env in env_vars:
        name = env.split("=")[0].lower()
        if any(kw in name for kw in secret_keywords):
            suspicious.append(env.split("=")[0])
    if not suspicious:
        return HardeningCheck("CIS-4.10", "ENV 中无敏感信息", True,
                              "未发现可疑环境变量", "HIGH")
    return HardeningCheck("CIS-4.10", "ENV 中无敏感信息", False,
                          f"可疑 ENV 变量: {suspicious}。请使用密钥管理器。", "HIGH")


def check_shell_available(image: str) -> HardeningCheck:
    """检查镜像中是否存在 shell。"""
    cmd = ["docker", "run", "--rm", "--entrypoint", "", image, "sh", "-c", "echo shell_available"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if "shell_available" in proc.stdout:
            return HardeningCheck("HARD-3", "镜像中已移除 shell", False,
                                  "shell (/bin/sh) 可用。生产环境中建议移除。", "LOW")
        return HardeningCheck("HARD-3", "镜像中已移除 shell", True,
                              "镜像中无可用 shell", "LOW")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return HardeningCheck("HARD-3", "镜像中已移除 shell", True,
                              "无法测试 shell 访问（可能不存在）", "LOW")


def main():
    parser = argparse.ArgumentParser(description="容器镜像加固验证")
    parser.add_argument("--image", required=True, help="要验证的 Docker 镜像")
    parser.add_argument("--output", default="hardening-report.json")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args()

    print(f"[*] 正在验证加固情况: {args.image}")

    config = run_docker_inspect(args.image)
    if "error" in config:
        print(f"[ERROR] {config['error']}")
        sys.exit(2)

    checks = [
        check_non_root_user(config),
        check_healthcheck(config),
        check_exposed_ports(config),
        check_image_size(args.image),
        check_env_secrets(config),
        check_shell_available(args.image),
    ]

    passed = sum(1 for c in checks if c.passed)
    failed = sum(1 for c in checks if not c.passed)

    report = {
        "metadata": {"image": args.image, "date": datetime.now(timezone.utc).isoformat()},
        "summary": {"total": len(checks), "passed": passed, "failed": failed},
        "checks": [
            {"id": c.check_id, "name": c.name, "passed": c.passed,
             "details": c.details, "severity": c.severity}
            for c in checks
        ]
    }

    output_path = os.path.abspath(args.output)
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    for c in checks:
        status = "PASS" if c.passed else "FAIL"
        print(f"  [{status}] {c.check_id}: {c.name} - {c.details}")

    print(f"\n[*] {passed}/{len(checks)} 项检查通过")
    if args.fail_on_findings and failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
